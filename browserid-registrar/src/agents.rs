//! Managed agents (registry-api-v1 §5.7): a warrant carrying `manage:agents`
//! lets its grantee, the manager, connect agents. The registry keeps one
//! registration per `(grantor, manager, agent)`, signs it with the key that
//! signs the status list its bit is on, and lets the owner cut one agent off.
//!
//! - `POST /api/v1/agents/register` and `/retire`: the manager's lane. No
//!   session; the body carries the manager's auth cert and the `Proof`
//!   header is signed by that cert's key.
//! - `GET /api/v1/warrants` gains `agents` on a manager's row
//!   ([`attach_agents`]); `POST /api/v1/agents/revoke` is the owner's, under
//!   a session.
//!
//! A registration names no grant, so it outlives a re-issued one. A set bit
//! is final: nothing here ever clears one. An agent whose registration was
//! revoked or retired is refused (`409 agent_revoked`), so a manager learns
//! of it; asked with `renew: true` it is registered again, on a new index,
//! and the old registration stays revoked.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use browserid_core::chain::{
    carries_as_scope, check_passable, AgentRegistration, AgentRegistrationClaims, MANAGE_AGENTS,
    TYP_AGENT_REGISTRATION,
};
use browserid_core::device::{DeviceCert, Holder, Warrant};
use browserid_core::identity::{email_parts, identity_eq, is_grantee_matcher, normalize_domain};
use browserid_core::{KeyPair, StatusRef};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::api::{ApiError, ApiUser, HostedStatusList, VerifiedDeviceCert};
use crate::consent::{delegator_of, scope_is_bare, status_list_uri, WarrantInfo};
use crate::models::{AgentRegistrationRecord, WarrantRecord};
use crate::session::{header_proof, replay_check, BodyHash};
use crate::RegistrarState;

const REGISTER_PATH: &str = "/api/v1/agents/register";
const RETIRE_PATH: &str = "/api/v1/agents/retire";

/// This registry's own limit (§5.7 lets it refuse): registrations, live or
/// not, under one (grantor, manager). Every registration takes a status
/// index for the life of the list, so the count is bounded.
pub const MAX_AGENTS_PER_MANAGER: usize = 256;

/// One agent on a manager's row of `GET /api/v1/warrants`.
#[derive(Debug, Clone, Serialize)]
pub struct AgentInfo {
    pub id: u64,
    pub agent: String,
    pub registered_at: DateTime<Utc>,
    pub revoked: bool,
    pub status: StatusRef,
}

fn internal(what: &str, e: impl std::fmt::Display) -> ApiError {
    ApiError::Internal(format!("{what}: {e}"))
}

fn invalid_warrant(reason: &'static str, d: &str) -> ApiError {
    ApiError::InvalidWarrant { reason, description: d.into() }
}

fn not_manager(d: &str) -> ApiError {
    ApiError::Forbidden { reason: "not_manager", description: d.into() }
}

/// An exact identity in the form registrations are keyed on (core §5):
/// local part byte-exact, domain lowercased and in A-label form. `None` for
/// a matcher or anything that is not one well-formed email.
pub(crate) fn norm_identity(s: &str) -> Option<String> {
    if is_grantee_matcher(s)
        || s.len() > 254
        || s.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let (local, domain) = email_parts(s)?;
    Some(format!("{local}@{}", normalize_domain(domain)?))
}

/// The host of an http(s) URI, port dropped: a registration's `iss`.
fn uri_host(uri: &str) -> Option<String> {
    let rest = uri.strip_prefix("https://").or_else(|| uri.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.contains('@') {
        return None;
    }
    let host = match authority.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        Some(_) => return None,
        None => authority,
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// The bit's subject on its list: one per registration key.
fn status_subject(grantor: &str, manager: &str, agent: &str) -> String {
    format!("{grantor}|{manager}|{agent}")
}

// ---------------------------------------------------------------------------
// The list a bit is on: the registrar's own, or one the host serves beside it.
// ---------------------------------------------------------------------------

enum List {
    Own,
    Hosted(Box<dyn HostedStatusList>),
}

/// The list at `uri`, when this registry serves it.
fn list_at(state: &RegistrarState, uri: &str) -> Option<List> {
    if uri == status_list_uri(&state.domain) {
        return Some(List::Own);
    }
    state.presentation_verifier.as_ref()?.hosted_status_list(uri).map(List::Hosted)
}

/// The index for `subject` on the list (allocated once) and its signing key.
fn slot(state: &RegistrarState, list: &List, subject: &str) -> Result<(u64, KeyPair), ApiError> {
    match list {
        List::Own => {
            let idx = state
                .store
                .get_or_allocate_status("agent", subject)
                .map_err(|e| internal("status allocation", e))?;
            Ok((idx, state.keypair.clone()))
        }
        List::Hosted(h) => h.slot(subject).map_err(|e| internal("hosted status list", e)),
    }
}

/// How many times one agent can be registered again after a revocation.
const MAX_REGISTRATIONS_AGAIN: u32 = 64;

/// An index for a registration that replaces a revoked one: the first of
/// the agent's later slots (`<subject>#1`, `#2`, …) whose bit is unset.
/// `None` when every one is used up.
async fn fresh_slot(state: &RegistrarState, uri: &str, subject: &str) -> Result<Option<(u64, KeyPair)>, ApiError> {
    for n in 1..=MAX_REGISTRATIONS_AGAIN {
        // The list is looked up each time: it is not held across the wait.
        let (idx, key) = {
            let list = list_at(state, uri).ok_or(ApiError::NotFound)?;
            slot(state, &list, &format!("{subject}#{n}"))?
        };
        if !bit_set(state, uri, idx).await? {
            return Ok(Some((idx, key)));
        }
    }
    Ok(None)
}

/// Is the bit set? Our own list is answered here; any other through the
/// host, fail-closed (an uncheckable bit reads as set).
async fn bit_set(state: &RegistrarState, uri: &str, idx: u64) -> Result<bool, ApiError> {
    if uri == status_list_uri(&state.domain) {
        return state.store.is_status_revoked_idx(idx).map_err(|e| internal("status", e));
    }
    Ok(match state.presentation_verifier.as_ref() {
        Some(v) => v.check_status_ref(uri, idx).await.unwrap_or(true),
        None => true,
    })
}

/// Set the bit. Sticky: nothing in this module clears one.
fn set_bit(state: &RegistrarState, uri: &str, idx: u64) -> Result<(), ApiError> {
    let done = if uri == status_list_uri(&state.domain) {
        state.store.set_status_revoked_idx(idx)
    } else {
        state.host.revoke_hosted_status(uri, idx)
    }
    .map_err(|e| internal("status", e))?;
    if !done {
        return Err(ApiError::Internal("a registration's status bit is on no list served here".into()));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The manager's lane: the carried auth cert and the header proof (§4.4).
// ---------------------------------------------------------------------------

/// Possession first, locally (the `Proof` header under the cert's own key,
/// over these body bytes, for this endpoint, once), then the validity bar
/// with `purpose: authentication` (§7.1), then the retired-key rule.
async fn manager_cert(
    state: &RegistrarState,
    hp: &crate::session::Proof,
    path: &str,
    bh: &str,
    cert_jws: &str,
) -> Result<VerifiedDeviceCert, ApiError> {
    let cert = DeviceCert::parse(cert_jws).map_err(|e| ApiError::InvalidCert {
        reason: "cert_malformed",
        description: format!("device_cert: {e}"),
    })?;
    let kid = cert.public_key().kid();
    if hp.kid != kid {
        return Err(ApiError::InvalidProof("the Proof key is not the carried cert's".into()));
    }
    hp.verify(&cert.public_key().to_typed())?;
    hp.check_claims(state, "POST", path, Some(bh))?;
    replay_check(state, &kid, &hp.jti)?;
    let verifier = state.presentation_verifier.as_ref().ok_or_else(|| {
        ApiError::Internal("device-cert verification is not configured on this host".into())
    })?;
    let v = verifier
        .verify_device_cert(cert_jws, "authentication")
        .await
        .map_err(|r| r.into_api_error("device_cert"))?;
    let retired = state
        .store
        .get_device_cert_by_pubkey(&v.pubkey)
        .map_err(|e| internal("cert lookup", e))?
        .is_some_and(|c| !c.is_active());
    if retired {
        return Err(ApiError::InvalidCert {
            reason: "cert_revoked",
            description: "device_cert: this key was retired here".into(),
        });
    }
    Ok(v)
}

fn names(cert: &VerifiedDeviceCert, identity: &str) -> bool {
    cert.identities.iter().any(|i| identity_eq(i, identity))
}

// ---------------------------------------------------------------------------
// POST /api/v1/agents/register
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterRequest {
    device_cert: String,
    warrant: String,
    agent: String,
    /// Register the agent again if its registration was revoked or retired.
    /// Without it that is refused: a manager that only asks for what it has
    /// must not undo the owner's cut-off.
    #[serde(default)]
    renew: bool,
}

/// The record of a warrant this registry holds: its status ref is on a list
/// served here and the indexed record's stored warrant is these exact bytes.
fn held(
    state: &RegistrarState,
    list: &List,
    jws: &str,
    grantor: &str,
    idx: u64,
) -> Result<Option<WarrantRecord>, ApiError> {
    let rows = match list {
        List::Own => state.store.warrants_by_status_idx(idx),
        // A hosted list keeps no index of the registry's rows: the record is
        // looked up on the account holding the grantor, and only for a
        // grantor at the domain the list serves.
        List::Hosted(h) => {
            let at_domain = email_parts(grantor)
                .is_some_and(|(_, d)| browserid_core::identity::domain_eq(d, &h.domain()));
            let owner = if at_domain {
                state.host.identity_holder(&delegator_of(grantor)).map_err(|e| internal("membership", e))?
            } else {
                None
            };
            match owner {
                Some(u) => state.store.list_warrants(u),
                None => Ok(Vec::new()),
            }
        }
    }
    .map_err(|e| internal("warrant lookup", e))?;
    Ok(rows.into_iter().find(|r| r.warrant == jws))
}

fn sign(
    iss: &str,
    grantor: &str,
    manager: &str,
    agent: &str,
    status: StatusRef,
    iat: Option<i64>,
    key: &KeyPair,
) -> Result<AgentRegistration, ApiError> {
    let reg = match iat {
        None => AgentRegistration::create(iss, grantor, manager, agent, status, key),
        // A re-signed registration keeps the time it was first registered.
        Some(iat) => AgentRegistration::from_claims(
            AgentRegistrationClaims {
                typ: TYP_AGENT_REGISTRATION.to_string(),
                iss: iss.to_string(),
                grantor: grantor.to_string(),
                manager: manager.to_string(),
                grantee: agent.to_string(),
                status,
                iat,
            },
            key,
        )
        .and_then(|r| AgentRegistration::parse(r.encoded())),
    };
    reg.map_err(|e| internal("registration", e))
}

/// `POST /api/v1/agents/register` — register one agent under one manager
/// grant; the checks run in §5.7's order.
pub async fn register(
    State(state): State<Arc<RegistrarState>>,
    headers: axum::http::HeaderMap,
    axum::Extension(BodyHash(bh)): axum::Extension<BodyHash>,
    body: Bytes,
) -> Result<Json<serde_json::Value>, ApiError> {
    let hp = header_proof(&headers)?;
    let req: RegisterRequest = serde_json::from_slice(&body)
        .map_err(|e| ApiError::InvalidRequest(format!("bad request body: {e}")))?;
    let cert = manager_cert(&state, &hp, REGISTER_PATH, &bh, &req.device_cert).await?;

    // The warrant is one this registry holds.
    let warrant = Warrant::parse(&req.warrant).map_err(|_| ApiError::NotFound)?;
    let claims = warrant.claims();
    let st = claims.status.clone().ok_or(ApiError::NotFound)?;
    let list = list_at(&state, &st.uri).ok_or(ApiError::NotFound)?;
    let record = held(&state, &list, &req.warrant, &claims.grantor, st.idx)?.ok_or(ApiError::NotFound)?;

    // The cert names this manager, on a holder the grant covers.
    let covered = claims.holder_matcher().is_some_and(|m| {
        Holder::new(cert.holder.clone()).is_ok_and(|h| m.matches(&h))
    });
    if !names(&cert, &claims.grantee) || !covered {
        return Err(not_manager("the carried cert is not the grant's grantee on a holder the grant covers"));
    }

    // The grant is live.
    let owned = state
        .host
        .identity_holder(&delegator_of(&claims.grantor))
        .map_err(|e| internal("membership", e))?
        == Some(record.user_id);
    if warrant.is_expired() || !owned || bit_set(&state, &st.uri, st.idx).await? {
        return Err(invalid_warrant(
            "grant_not_live",
            "the grant is expired or revoked, or its grantor is not an active identity of the account",
        ));
    }

    // It may be passed on.
    if !claims.scopes.iter().any(|s| s.scope() == MANAGE_AGENTS)
        || claims.scopes.iter().any(|s| s.scope() == MANAGE_AGENTS && !scope_is_bare(s))
    {
        return Err(invalid_warrant("not_passable", "the grant does not carry manage:agents, bare"));
    }
    if carries_as_scope(&claims.scopes) {
        return Err(invalid_warrant("as_scope", "a grant carrying an as: scope cannot be passed on"));
    }
    // Core's remaining parent rules (an exact grantee, exactly one holder
    // entry): a grant failing them could never verify under an agent record.
    if let Err(e) = check_passable(claims) {
        return Err(invalid_warrant("not_passable", &e.to_string()));
    }

    // The agent.
    let agent = norm_identity(&req.agent)
        .ok_or_else(|| ApiError::InvalidRequest("agent must be one exact identity (an email address)".into()))?;
    if identity_eq(&agent, &claims.grantor) {
        return Err(invalid_warrant("agent_is_grantor", "the grantor's own address cannot be a managed agent"));
    }
    let (Some(grantor), Some(manager)) = (norm_identity(&claims.grantor), norm_identity(&claims.grantee)) else {
        return Err(invalid_warrant("not_passable", "the grant's grantor and grantee must be exact identities"));
    };
    let agent_revoked = || ApiError::Conflict {
        reason: "agent_revoked",
        description: "this agent's registration under this manager was revoked or retired".into(),
    };
    let subject = status_subject(&grantor, &manager, &agent);
    let existing = state
        .store
        .get_agent_registration(&grantor, &manager, &agent)
        .map_err(|e| internal("registration lookup", e))?;

    if let Some(rec) = existing {
        if bit_set(&state, &rec.status_uri, rec.status_idx).await? {
            // Revoked or retired: that registration stays so. Asked to, the
            // agent gets a new one, on an index of its own, on the grant's
            // list.
            if !req.renew {
                return Err(agent_revoked());
            }
            let (idx, key) = fresh_slot(&state, &st.uri, &subject).await?.ok_or_else(agent_revoked)?;
            let iss = uri_host(&st.uri).ok_or_else(|| ApiError::Internal("status uri has no host".into()))?;
            let reg = sign(&iss, &grantor, &manager, &agent, StatusRef { uri: st.uri.clone(), idx }, None, &key)?;
            let at = DateTime::from_timestamp(reg.claims().iat, 0).unwrap_or_else(Utc::now);
            let renewed = state
                .store
                .renew_agent_registration(rec.id, &st.uri, idx, reg.encoded(), at)
                .map_err(|e| internal("registration store", e))?;
            if !renewed {
                return Err(ApiError::Internal("the registration to renew is gone".into()));
            }
            tracing::info!(
                grantor = %&crate::session::b64url_sha256_pub(grantor.as_bytes())[..12],
                manager = %&crate::session::b64url_sha256_pub(manager.as_bytes())[..12],
                "managed agent registered again after a revoked registration"
            );
            return Ok(Json(serde_json::json!({ "registration": reg.encoded() })));
        }
        if rec.status_uri != st.uri {
            // One registration per key, valid only under grants on its own
            // list (core §5): this grant is on another.
            return Err(ApiError::Forbidden {
                reason: "registration_refused",
                description: "this agent is registered on another status list than the grant's".into(),
            });
        }
        // The same registration again; re-signed only when the list's key
        // has rotated past the one that signed it.
        let (_, key) = slot(&state, &list, &subject)?;
        let still_good = AgentRegistration::parse(&rec.registration)
            .and_then(|r| r.verify(&key.public_key(), &rec.status_uri))
            .is_ok();
        if still_good {
            return Ok(Json(serde_json::json!({ "registration": rec.registration })));
        }
        let iss = uri_host(&rec.status_uri).ok_or_else(|| ApiError::Internal("status uri has no host".into()))?;
        let reg = sign(
            &iss,
            &grantor,
            &manager,
            &agent,
            StatusRef { uri: rec.status_uri.clone(), idx: rec.status_idx },
            Some(rec.registered_at.timestamp()),
            &key,
        )?;
        state
            .store
            .set_agent_registration_jws(rec.id, reg.encoded())
            .map_err(|e| internal("registration store", e))?;
        return Ok(Json(serde_json::json!({ "registration": reg.encoded() })));
    }

    // A new registration. This registry's own limit first (§5.7 MAY).
    let count = state
        .store
        .list_agent_registrations(&grantor, &manager)
        .map_err(|e| internal("registration lookup", e))?
        .len();
    if count >= MAX_AGENTS_PER_MANAGER {
        return Err(ApiError::Forbidden {
            reason: "registration_refused",
            description: format!("at most {MAX_AGENTS_PER_MANAGER} agents are registered under one manager"),
        });
    }
    let (idx, key) = slot(&state, &list, &subject)?;
    // A bit set with no row (a hosted list revoked wholesale): final too.
    if bit_set(&state, &st.uri, idx).await? {
        return Err(agent_revoked());
    }
    let iss = uri_host(&st.uri).ok_or_else(|| ApiError::Internal("status uri has no host".into()))?;
    let reg = sign(&iss, &grantor, &manager, &agent, StatusRef { uri: st.uri.clone(), idx }, None, &key)?;
    let stored = state
        .store
        .insert_agent_registration(AgentRegistrationRecord {
            id: 0, // assigned by the store
            grantor,
            manager,
            agent,
            status_uri: st.uri.clone(),
            status_idx: idx,
            registration: reg.encoded().to_string(),
            registered_at: DateTime::from_timestamp(reg.claims().iat, 0).unwrap_or_else(Utc::now),
        })
        .map_err(|e| internal("registration store", e))?;
    tracing::info!(
        grantor = %&crate::session::b64url_sha256_pub(stored.grantor.as_bytes())[..12],
        manager = %&crate::session::b64url_sha256_pub(stored.manager.as_bytes())[..12],
        "managed agent registered"
    );
    Ok(Json(serde_json::json!({ "registration": stored.registration })))
}

// ---------------------------------------------------------------------------
// POST /api/v1/agents/retire
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetireRequest {
    device_cert: String,
    grantor: String,
    manager: String,
    agent: String,
}

/// `POST /api/v1/agents/retire` — the manager retires a registration it
/// made. Sets the bit; needs no live grant; a second retire is a `204`.
pub async fn retire(
    State(state): State<Arc<RegistrarState>>,
    headers: axum::http::HeaderMap,
    axum::Extension(BodyHash(bh)): axum::Extension<BodyHash>,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let hp = header_proof(&headers)?;
    let req: RetireRequest = serde_json::from_slice(&body)
        .map_err(|e| ApiError::InvalidRequest(format!("bad request body: {e}")))?;
    let cert = manager_cert(&state, &hp, RETIRE_PATH, &bh, &req.device_cert).await?;
    if !names(&cert, &req.manager) {
        return Err(not_manager("the carried cert does not name the manager"));
    }
    let (Some(grantor), Some(manager), Some(agent)) =
        (norm_identity(&req.grantor), norm_identity(&req.manager), norm_identity(&req.agent))
    else {
        return Err(ApiError::NotFound);
    };
    let rec = state
        .store
        .get_agent_registration(&grantor, &manager, &agent)
        .map_err(|e| internal("registration lookup", e))?
        .ok_or(ApiError::NotFound)?;
    set_bit(&state, &rec.status_uri, rec.status_idx)?;
    tracing::info!(
        manager = %&crate::session::b64url_sha256_pub(rec.manager.as_bytes())[..12],
        "managed agent retired by its manager (status bit set)"
    );
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// The owner's side: the list on a manager's row, and revoke.
// ---------------------------------------------------------------------------

/// The (grantor, manager) a listed row's registrations are keyed on, when
/// the row is a manager's: its scopes carry the marker.
fn manager_pair(w: &WarrantInfo) -> Option<(String, String)> {
    if !w.scopes.iter().any(|s| s.scope() == MANAGE_AGENTS) {
        return None;
    }
    // The signed claims are what a registration was keyed on; the row's own
    // columns stand in when the stored JWS no longer parses.
    let (grantor, grantee) = match Warrant::parse(&w.warrant) {
        Ok(p) => (p.claims().grantor.clone(), p.claims().grantee.clone()),
        Err(_) => (w.grantor.clone(), w.grantee.clone()),
    };
    Some((norm_identity(&grantor)?, norm_identity(&grantee)?))
}

/// Give every manager's row its `agents` (§5.7): the registrations for (its
/// grantor, its grantee). Rows for the same pair carry the same list; it is
/// present when empty and stays on a revoked row.
pub(crate) async fn attach_agents(
    state: &RegistrarState,
    warrants: &mut [WarrantInfo],
) -> Result<(), ApiError> {
    let mut by_pair: std::collections::HashMap<(String, String), Vec<AgentInfo>> = Default::default();
    for w in warrants.iter_mut() {
        if !w.scopes.iter().any(|s| s.scope() == MANAGE_AGENTS) {
            continue;
        }
        let Some(pair) = manager_pair(w) else {
            w.agents = Some(Vec::new());
            continue;
        };
        if !by_pair.contains_key(&pair) {
            let mut agents = Vec::new();
            for r in state
                .store
                .list_agent_registrations(&pair.0, &pair.1)
                .map_err(|e| internal("registration lookup", e))?
            {
                agents.push(AgentInfo {
                    id: r.id,
                    revoked: bit_set(state, &r.status_uri, r.status_idx).await?,
                    agent: r.agent,
                    registered_at: r.registered_at,
                    status: StatusRef { uri: r.status_uri, idx: r.status_idx },
                });
            }
            by_pair.insert(pair.clone(), agents);
        }
        w.agents = by_pair.get(&pair).cloned();
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeRequest {
    id: u64,
}

/// `POST /api/v1/agents/revoke` — the owner cuts off one agent by setting
/// its bit; sticky; a second revoke is a `204`. Owner-scoped: the
/// registration is one listed on the caller's rows, or its grantor is an
/// active identity of the caller's account; anything else is a `404`.
pub async fn revoke(
    State(state): State<Arc<RegistrarState>>,
    user: ApiUser,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let req: RevokeRequest = serde_json::from_slice(&body)
        .map_err(|e| ApiError::InvalidRequest(format!("bad request body: {e}")))?;
    let rec = state
        .store
        .get_agent_registration_by_id(req.id)
        .map_err(|e| internal("registration lookup", e))?
        .ok_or(ApiError::NotFound)?;
    let listed = crate::consent::list_warrants_core(&state, user.user_id)
        .map_err(|e| internal("warrant lookup", e))?
        .iter()
        .filter_map(manager_pair)
        .any(|(g, m)| g == rec.grantor && m == rec.manager);
    let owns = listed
        || state
            .host
            .identity_holder(&delegator_of(&rec.grantor))
            .map_err(|e| internal("membership", e))?
            == Some(user.user_id);
    if !owns {
        return Err(ApiError::NotFound);
    }
    set_bit(&state, &rec.status_uri, rec.status_idx)?;
    tracing::info!(
        grantor = %&crate::session::b64url_sha256_pub(rec.grantor.as_bytes())[..12],
        "managed agent revoked by its owner (status bit set)"
    );
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identities_are_keyed_exact_with_a_normalized_domain() {
        assert_eq!(norm_identity("Bot@Example.COM").as_deref(), Some("Bot@example.com"));
        assert_ne!(norm_identity("Bot@example.com"), norm_identity("bot@example.com"));
        for bad in ["", "*", "*@example.com", "no-at", "a@b@c", "a b@example.com", "@example.com", "a@"] {
            assert_eq!(norm_identity(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_registrations_issuer_is_the_lists_host_without_its_port() {
        assert_eq!(uri_host("https://browserid.me/.well-known/browserid-status").as_deref(), Some("browserid.me"));
        assert_eq!(uri_host("http://127.0.0.1:4321/.well-known/browserid-status").as_deref(), Some("127.0.0.1"));
        assert_eq!(uri_host("https://Idp.Example/status/tenant.example").as_deref(), Some("idp.example"));
        assert_eq!(uri_host("https://u@h/x"), None);
        assert_eq!(uri_host("ftp://h/x"), None);
    }
}
