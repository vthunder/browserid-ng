//! Access-presentation verification for BrowserID-NG (device-cert model)
//!
//! Provides HTTP-based domain discovery and DNSSEC-rooted verification of a
//! presentation read by type (spec §6.1): the four objects
//! `access_cert~assertion~warrant~config_cert`, or the seven a managed agent
//! presents, with one `agent_record~config_cert~registration` link between
//! the assertion and the warrant.

use browserid_core::{
    chain::{StatusSubject, VerifiedChain},
    BindingSet, ChainPresentation, IssuerKeys, RecordBundle, ScopeEntry, StatusListToken, StatusRef,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::fetch::{self, check_status_url, Failed};
use crate::lists::{StatusLists, MAX_TTL_SECONDS};

// ===========================================================================
// Device-cert model verification (DC Phase 6) — the 4-object presentation
// `access_cert ~ assertion ~ warrant ~ config_cert`, DNSSEC-rooted with the
// SAME primary/fallback conformance as `verify_assertion_with_dns`.
// ===========================================================================

/// Result of verifying a device-cert access presentation.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AccessVerificationResult {
    pub status: String, // "okay" | "failure"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// The ACTING identity — the warrant's grantee (== the access-cert
    /// identity). Equals `email` for an as-you presentation; differs when an
    /// agent acted on the attributed identity's behalf. RPs get both names.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grantee: Option<String>,
    /// The opaque holder id the presentation carried (which of the user's
    /// things acted). Advisory; the old user/agent subject axis is gone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub holder: Option<String>,
    /// The warrant's scope entries, **verbatim** (spec §5, audit 2026-11 D7 /
    /// S7): a verifier is a relay for scope parameters, never a filter. On
    /// the wire a parameterless entry is the bare scope string (unchanged
    /// shape) and a parameterized entry is the object (`{"scope", …}`), so a
    /// `cap` on a `pay:` entry reaches the audience that enforces it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<ScopeEntry>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// The grantee/actor's issuer (the access cert's `iss`). Equals `issuer`
    /// for an as-you presentation; differs for a cross-issuer delegated grant
    /// (audit D2, bean i9rr).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grantee_issuer: Option<String>,
    /// The presentation's status refs (access cert / config cert / warrant,
    /// whichever are present), so the RP can re-check revocation later —
    /// on session activity via `POST /status/check` — without retaining the
    /// (short-lived) presentation itself. Bean 6u70. A managed agent's
    /// presentation adds the manager's config cert's ref and the
    /// registration's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_refs: Option<Vec<StatusRef>>,
    /// Managed agents (spec §6.1 step 9), present only when the presentation
    /// carried a link: the agent that acted (equal to `grantee`). `email`
    /// stays the owner, and `scopes` are the agent record's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// Present only with a link: the manager that passed the owner's grant
    /// on to `actor`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manager: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl AccessVerificationResult {
    pub fn fail(reason: impl Into<String>) -> Self {
        Self { status: "failure".into(), email: None, grantee: None, holder: None, scopes: None, issuer: None, grantee_issuer: None, status_refs: None, actor: None, manager: None, reason: Some(reason.into()) }
    }
}

/// Where a verifier resolves revocation status (core §6.4) — all three
/// checks fail-closed.
///
/// A ref whose `uri` is this deployment's **own** status list is checked
/// authoritatively against the local store (no network, no staleness). Any
/// other ref is a **foreign** list: fetched over HTTPS, bound to its
/// publishing authority (the list's `iss` claim MUST be the URI's host, and
/// the signature MUST verify under that domain's discovered key), and cached
/// while fresh. An unreachable, stale, or unverifiable list rejects the
/// presentation — "cannot prove unrevoked" is a failure, per spec §6.4.
pub struct StatusCtx<'a> {
    /// This deployment's own status-list URI
    /// (`browserid_registrar::consent::status_list_uri`)
    pub own_uri: String,
    /// Authoritative local check: is `idx` revoked on our own list?
    pub is_own_revoked: &'a (dyn Fn(u64) -> Result<bool, String> + Send + Sync),
    /// Verified foreign lists, by address
    pub cache: &'a StatusLists,
    /// Relax the SSRF guard on foreign status fetches (audit H1) to permit
    /// `http` and private/loopback hosts. MUST be `false` in production; set
    /// `true` only for localhost dev and tests, where status authorities are
    /// served on `127.0.0.1`.
    pub allow_private_hosts: bool,
}

/// Max bytes read from a foreign status list before rejecting (audit H1/M4).
/// A status list is a zlib-compressed, base64url bitstring; the decompressor is
/// separately capped at 4 MiB (`status.rs`), so a few MiB of transport is ample
/// and bounds a malicious server's response.
const MAX_STATUS_BODY: usize = 4 * 1024 * 1024;

/// How long a FAILED foreign status fetch is remembered (audit M4 follow-up).
/// Without this, an address that does not answer stalls every request for the
/// full timeout. Remembering the failure briefly turns repeats into instant
/// rejects; correctness is unchanged (fail-closed either way), only the stall
/// goes. Short, so a recovering authority is retried quickly.
const FAILED_FOR: Duration = Duration::from_secs(30);
/// The most of them. Each is an address of at most
/// [`fetch::STATUS_URL_MAX`] bytes.
const MOST_FAILED: usize = 1024;

/// An address whose index lies past the end of the kept copy is read again
/// at once, unless the copy is younger than this.
const READ_AGAIN_AFTER: Duration = Duration::from_secs(2);

/// Addresses that did not give a list a moment ago, for the whole process
/// (whether an address answers does not depend on who asks).
fn failed() -> &'static Mutex<HashMap<String, Instant>> {
    static FAILED: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
    FAILED.get_or_init(Mutex::default)
}

fn remember_failed(uri: &str) {
    let mut failed = failed().lock().unwrap();
    failed.retain(|_, at| at.elapsed() < FAILED_FOR);
    if failed.len() < MOST_FAILED {
        failed.insert(uri.to_string(), Instant::now());
    }
}

/// The list's signer must be authoritative for the URI's host — the
/// credential's issuer chose the URI, and a list served there is only
/// honored if signed by a key that answers for that host (else a
/// compromised host could serve someone else's all-clear list). Two hosts
/// qualify: the issuer domain itself, and the issuer's DNSSEC-declared
/// `host=` serving host (a hosted primary publishes no web content at its
/// own domain, so its list lives on its provider; the declaration rides
/// the same authenticated record as the key, bean g5qt).
fn uri_matches_issuer(uri: &str, iss: &str, serving_host: Option<&str>) -> bool {
    let Some(uri_host) = uri_authority(uri) else { return false };
    uri_host == iss || serving_host.is_some_and(|sh| uri_host == sh)
}

/// The host a status-list URI names, with its port when the URI gives one:
/// the name a list served there is bound to.
fn uri_authority(uri: &str) -> Option<String> {
    let u = reqwest::Url::parse(uri).ok()?;
    let host = u.host_str()?;
    Some(match u.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    })
}

/// The issuer keys that may sign for the status list at `uri`, claimed by
/// `iss`: `iss` is resolved by discovery (DNSSEC-rooted, §3.2) and must
/// answer for the URI's host ([`uri_matches_issuer`]). One trust path, two
/// users: a fetched status list (`iss` is the list's claim), and an agent
/// registration (§6.3: `iss` is the URI's host itself).
///
/// The flag says whether the keys are `iss`'s own: `false` when `iss`
/// publishes no record and discovery answered with the fallback broker's.
async fn status_authority_keys(
    uri: &str,
    iss: &str,
    discoverer: &impl crate::discovery::Discoverer,
) -> Result<(browserid_core::IssuerKeys, bool), String> {
    let disc = discoverer
        .discover(iss)
        .await
        .map_err(|e| format!("status issuer discovery '{iss}': {e}"))?;
    if !uri_matches_issuer(uri, iss, disc.serving_host.as_deref()) {
        return Err(format!("list at {uri} signed by non-authoritative issuer '{iss}'"));
    }
    let own = disc.is_primary || disc.authoritative_domain == iss;
    let keys = disc
        .document
        .issuer_keys
        .ok_or_else(|| format!("status issuer '{iss}' has no key"))?;
    Ok((keys, own))
}

/// The keys an agent registration verifies under (§6.3): those of whoever
/// signs the status list at `uri`, the list the registration's bit is on.
///
/// The signer is named by the list itself: this deployment for its own
/// list, otherwise the `iss` of the list served at `uri`, fetched and
/// verified as for any status check (and cached). Its keys then come from
/// [`status_authority_keys`], the path that verified the list. So a
/// registry's own list gives the registry's keys, and a hosted primary's
/// list on its provider gives that primary's keys, as it does for the list.
async fn registry_keys(
    uri: &str,
    discoverer: &impl crate::discovery::Discoverer,
    status: &StatusCtx<'_>,
) -> Result<browserid_core::IssuerKeys, String> {
    let signer = if uri == status.own_uri {
        uri_authority(uri).ok_or_else(|| format!("status uri '{uri}' names no host"))?
    } else {
        fetch_foreign_status_list(uri, discoverer, status.cache, status.allow_private_hosts)
            .await?
            .claims()
            .iss
            .clone()
    };
    let (keys, own) = status_authority_keys(uri, &signer, discoverer).await?;
    // A name with no record of its own resolves to the fallback broker's
    // keys. Those are not that signer's keys.
    if !own {
        return Err(format!("'{signer}' publishes no issuer key of its own"));
    }
    Ok(keys)
}

/// Fresh (cache-busting) foreign-status check, for the post-revocation
/// confirmation path (browserid-ng-ft55): evict any cached list for the
/// ref's uri first, so a just-flipped bit is never masked by a younger-
/// than-TTL cache entry. The fresh fetch re-verifies and re-caches.
pub async fn check_foreign_status_fresh(
    r: &StatusRef,
    discoverer: &impl crate::discovery::Discoverer,
    cache: &StatusLists,
    allow_private: bool,
) -> Result<bool, String> {
    cache.remove(&r.uri);
    failed().lock().unwrap().remove(&r.uri);
    check_foreign_status(r, discoverer, cache, allow_private).await
}

/// Check a foreign status ref fail-closed: `Ok(revoked)`, or `Err` when the
/// check cannot be made (which the caller MUST treat as a rejection).
///
/// A list that does not reach the index proves nothing. The kept copy may
/// just be older than the index, so it is read again first.
pub async fn check_foreign_status(
    r: &StatusRef,
    discoverer: &impl crate::discovery::Discoverer,
    cache: &StatusLists,
    allow_private: bool,
) -> Result<bool, String> {
    let mut list = fetch_foreign_status_list(&r.uri, discoverer, cache, allow_private).await?;
    if list.revoked(r.idx).is_none() && cache.get(&r.uri).is_some_and(|(_, fetched)| fetched.elapsed() >= READ_AGAIN_AFTER) {
        cache.remove(&r.uri);
        list = fetch_foreign_status_list(&r.uri, discoverer, cache, allow_private).await?;
    }
    list.revoked(r.idx).ok_or_else(|| "the status list does not reach this index".to_string())
}

/// Fetch the VERIFIED status list published at `uri`, serving from the cache
/// while fresh. Every returned token has passed the full authority chain:
/// guarded fetch, issuer == URI host, signature under the issuer's
/// discovered key, freshness cap. Shared by the in-process revocation checks
/// above and by `GET /status/proxy` (bean 6u70), which re-serves the token to
/// RP pages — the verification is what keeps that endpoint from being an open
/// proxy: it can only ever emit a valid, issuer-signed status list.
pub async fn fetch_foreign_status_list(
    uri: &str,
    discoverer: &impl crate::discovery::Discoverer,
    cache: &StatusLists,
    allow_private: bool,
) -> Result<Arc<StatusListToken>, String> {
    let url = check_status_url(uri, allow_private).map_err(|e| format!("the status list's address is refused: {e}"))?;
    if let Some((list, _)) = cache.get(uri) {
        return Ok(list);
    }
    // Recently failed → refuse instantly instead of stalling on the network
    // again (audit M4 follow-up; still fail-closed).
    if failed().lock().unwrap().get(uri).is_some_and(|at| at.elapsed() < FAILED_FOR) {
        return Err("the status list could not be read a moment ago (cached failure)".into());
    }

    let refused = |e: Failed| {
        if matches!(e, Failed::NoAnswer(_)) {
            remember_failed(uri);
        }
        format!("the status list: {e}")
    };
    let body = fetch::get(url, MAX_STATUS_BODY, allow_private).await.map_err(refused)?;
    let token = std::str::from_utf8(&body.bytes)
        .map_err(|e| e.to_string())
        .and_then(|text| StatusListToken::parse(text.trim()).map_err(|e| e.to_string()))
        .map_err(|_| refused(Failed::NoAnswer("what is served there is not one".into())))?;
    // It counts as being read while its issuer is looked up.
    let _unpacked = fetch::take_room(token.footprint()).map_err(refused)?;

    // From here on a failure is not remembered: it may come from what is
    // known about the issuer, which may be out of date.
    let iss = token.claims().iss.clone();
    let (keys, _) = status_authority_keys(uri, &iss, discoverer).await?;
    token.verify_issuer(&keys, uri).map_err(|e| e.to_string())?;
    if !token.is_fresh_capped(0, MAX_TTL_SECONDS) {
        return Err("the status list is out of date".into());
    }
    let token = Arc::new(token);
    cache.insert(uri, token.clone());
    Ok(token)
}

/// Refuses status addresses that would never be read, before anything is
/// looked up. This deployment's own list is not fetched, so its address is
/// not judged.
fn check_status_urls<'a>(refs: impl IntoIterator<Item = (&'static str, Option<&'a StatusRef>)>, status: &StatusCtx<'_>) -> Result<(), String> {
    for (label, r) in refs {
        let Some(r) = r.filter(|r| r.uri != status.own_uri) else { continue };
        check_status_url(&r.uri, status.allow_private_hosts).map_err(|e| format!("{label} status.uri is refused: {e}"))?;
    }
    Ok(())
}

/// Result of validating a held record (`warrant ~ config_cert`, spec §6.4
/// steps 1b–1e). Record validation authenticates no one: an `okay` here means
/// the record is authentic and unrevoked — redemption authority is custody
/// plus subject matching, both at the resource.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RecordValidationResult {
    pub status: String, // "okay" | "failure"
    /// The attributed identity (the record's grantor).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grantor: Option<String>,
    /// The acting identity: an exact email, or (admission-only) a grantee
    /// matcher (`*` / `*@<domain>`) — permission, never attribution.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grantee: Option<String>,
    /// The record's binding set, normalized (a v1 record reads as a one-entry
    /// holder set; a singular set serializes as the bare-object shorthand).
    /// For `connection` entries, `client_name` is display-only and unverified.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binding: Option<BindingSet>,
    /// The record's scope entries, verbatim — see
    /// [`AccessVerificationResult::scopes`] for the wire shape.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<ScopeEntry>>,
    /// The grantor's IdP (the config cert's issuer).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// The record's status refs (config cert / warrant), for the resource's
    /// per-use fail-closed re-checks (`POST /status/check`) — §6.4's split
    /// rule: status and expiry are live bounds, not acquisition-time facts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_refs: Option<Vec<StatusRef>>,
    /// The warrant's `exp` (unix seconds) — the other live bound the resource
    /// must re-check per use.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl RecordValidationResult {
    pub fn fail(reason: impl Into<String>) -> Self {
        Self {
            status: "failure".into(),
            grantor: None,
            grantee: None,
            binding: None,
            scopes: None,
            issuer: None,
            status_refs: None,
            expires_at: None,
            reason: Some(reason.into()),
        }
    }
}

/// Validate a held `warrant ~ config_cert` record (operation A, spec §6.4
/// steps 1b–1e) — the hosted two-object record-validation call beside
/// `/verify`. No caller authentication: anyone holding the record holds
/// attributed paper, readable and spendable nowhere (§6.4).
///
/// Step 1a (parse, per-version shape matrix) is `RecordBundle::parse`; 1b
/// resolves the config cert's issuer with the same DNSSEC-rooted conformance
/// rule as `/verify` (authoritative for the grantor's domain, §8.1
/// fallbacks); 1c–1d run in core; 1e checks the status refs fail-closed.
pub async fn validate_record_with_dns(
    record: &str,
    audience: &str,
    discoverer: &impl crate::discovery::Discoverer,
    accepted_fallbacks: &[String],
    status: StatusCtx<'_>,
) -> RecordValidationResult {
    let bundle = match RecordBundle::parse(record) {
        Ok(b) => b,
        Err(e) => return RecordValidationResult::fail(format!("parse: {e}")),
    };

    let grantor = bundle.warrant.claims().grantor.clone();
    let grantor_domain = match browserid_core::identity::email_domain(&grantor) {
        Some(d) => d.to_string(),
        None => return RecordValidationResult::fail("warrant grantor is not an email"),
    };
    let cc_iss = bundle.config_cert.claims().iss.clone();

    // What needs no lookup comes first.
    let own = check_status_urls([("config cert", bundle.config_cert.claims().status.as_ref()), ("warrant", bundle.warrant.claims().status.as_ref())], &status)
        .and_then(|()| bundle.warrant.verify(&bundle.config_cert.claims().public_key).map_err(|e| e.to_string()));
    if let Err(e) = own {
        return RecordValidationResult::fail(e);
    }

    // §6.4 step 1b: the config cert's issuer, DNSSEC-resolved and required
    // authoritative for the grantor's domain.
    let (config_key, config_host) = match resolve_conformant(discoverer, accepted_fallbacks, &grantor_domain, &cc_iss, |k| {
        bundle.config_cert.verify_issuer(k)
    })
    .await
    {
        Ok(k) => k,
        Err(e) => return RecordValidationResult::fail(e),
    };

    let v = match bundle.validate(audience, |req_iss| {
        if req_iss == cc_iss {
            Ok(config_key.clone())
        } else {
            Err(browserid_core::Error::InvalidProvisioning(format!(
                "issuer '{req_iss}' not authoritative"
            )))
        }
    }) {
        Ok(v) => v,
        Err(e) => return RecordValidationResult::fail(e.to_string()),
    };

    // §6.3: the config cert's status authority must be its own issuer (W6-4).
    if let Err(e) = check_cert_status_host("config cert", &v.config_status, &cc_iss, config_host.as_deref()) {
        return RecordValidationResult::fail(e);
    }

    // §6.4 step 1e: fail-closed status on each chain object that carries a
    // ref — config cert → its IdP; warrant → the hosted registry (always
    // present on v2, optional on v1).
    for (label, r) in [("config cert", &v.config_status), ("warrant", &v.warrant_status)] {
        let Some(r) = r else { continue };
        let revoked = if r.uri == status.own_uri {
            (status.is_own_revoked)(r.idx)
        } else {
            check_foreign_status(r, discoverer, status.cache, status.allow_private_hosts).await
        };
        match revoked {
            Ok(false) => {}
            Ok(true) => return RecordValidationResult::fail(format!("{label} revoked")),
            Err(e) => {
                return RecordValidationResult::fail(format!(
                    "{label} status unavailable (fail-closed): {e}"
                ))
            }
        }
    }

    let status_refs = v.status_refs();
    RecordValidationResult {
        status: "okay".into(),
        grantor: Some(v.grantor),
        grantee: Some(v.grantee),
        binding: Some(v.binding),
        scopes: Some(v.scope_entries),
        issuer: Some(v.grantor_issuer),
        status_refs: if status_refs.is_empty() { None } else { Some(status_refs) },
        expires_at: Some(bundle.warrant.claims().exp),
        reason: None,
    }
}

/// Resolve the published IdP key for `iss`, enforcing that `iss` is
/// authoritative for `domain`: a primary domain must be served by its own
/// `iss == domain`; a no-primary domain must name an accepted fallback. This
/// is the conformance rule applied independently to each identity in a
/// presentation — the grantee (access cert) under its domain, and the grantor
/// (config cert) under its own, which need not be the same IdP.
pub async fn resolve_conformant_key(
    discoverer: &impl crate::discovery::Discoverer,
    accepted_fallbacks: &[String],
    domain: &str,
    iss: &str,
) -> Result<IssuerKeys, String> {
    resolve_conformant(discoverer, accepted_fallbacks, domain, iss, |_| Ok(())).await.map(|(k, _)| k)
}

/// [`resolve_conformant_key`] plus the ISSUER's DNSSEC-declared `host=`
/// serving host (`None` when the issuer serves its own surface) — the second
/// host a cert's `status.uri` may name (§6.3, [`uri_matches_issuer`]).
///
/// `check` says whether what `iss` is said to have signed verifies under its
/// keys. It runs as soon as they are known, before anything else is looked
/// up: whoever makes certificates up can name any domain in them, and each
/// lookup costs.
async fn resolve_conformant(
    discoverer: &impl crate::discovery::Discoverer,
    accepted_fallbacks: &[String],
    domain: &str,
    iss: &str,
    check: impl Fn(&IssuerKeys) -> browserid_core::Result<()>,
) -> Result<(IssuerKeys, Option<String>), String> {
    let accepted = accepted_fallbacks.iter().any(|f| f == iss);
    let checked = |found: crate::FallbackResult| {
        let keys = found.document.issuer_keys.ok_or_else(|| "issuer has no key".to_string())?;
        check(&keys).map_err(|e| e.to_string())?;
        Ok::<_, String>((keys, found.serving_host))
    };
    if iss == domain {
        let found = discoverer.discover(domain).await.map_err(|e| format!("discovery failed: {e}"))?;
        // (A fallback may speak for its own domain without a record of it.)
        if !found.is_primary && !(accepted && found.authoritative_domain == iss) {
            return Err(format!("issuer '{iss}' is not an accepted fallback"));
        }
        return checked(found);
    }
    if !accepted {
        // Whether or not `domain` has an issuer of its own, it is not this one,
        // so there is nothing to look up.
        return Err(format!("issuer '{iss}' is not an accepted fallback"));
    }
    let fallback = discoverer.discover(iss).await.map_err(|e| format!("fallback discovery failed: {e}"))?;
    if !fallback.is_primary && fallback.authoritative_domain != iss {
        return Err(format!("fallback discovery failed: '{iss}' publishes no key of its own"));
    }
    let keys = checked(fallback)?;
    // The fallback may speak only for a domain with no issuer of its own.
    let own = discoverer.discover_own(domain).await.map_err(|e| format!("discovery failed: {e}"))?;
    if own.found.is_some() {
        return Err(format!("issuer '{iss}' is not authorized for primary domain '{domain}'"));
    }
    Ok(keys)
}

/// §6.3 (2026-11 text), the cert-side clause of threat-model I9: a CERT's
/// `status.uri` host MUST be the cert's own `iss` or the `host=` its `iss`
/// domain's `_browserid` record delegates to. Without this a primary's cert
/// could name any list — including this deployment's own, answered locally
/// by the own-list shortcut — and its IdP's revocation would never be
/// consulted. Warrants are exempt: their `status.uri` is signer-chosen (the
/// registry that allocated the index; S4), bound by the list-signer rule
/// instead. Audit 2026-11 W6-4.
fn check_cert_status_host(
    label: &str,
    r: &Option<StatusRef>,
    iss: &str,
    serving_host: Option<&str>,
) -> Result<(), String> {
    let Some(r) = r else { return Ok(()) };
    if !uri_matches_issuer(&r.uri, iss, serving_host) {
        return Err(format!(
            "{label} status.uri host is not its issuer '{iss}' (or the host= its _browserid record delegates to): {}",
            r.uri
        ));
    }
    Ok(())
}

/// Verify a presentation: `access_cert~assertion~warrant~config_cert`, or a
/// managed agent's seven objects (one `agent_record~config_cert~registration`
/// link before the warrant), read by type (§6.1 step 1).
///
/// Enforces conformance: the access cert AND each config cert must be issued
/// by their own identity's IdP (a primary for a primary domain; an accepted
/// fallback for a no-primary domain). The issuers may differ — an
/// on-behalf-of warrant attributes to the GRANTOR (the config cert's
/// identity), whose IdP is not necessarily the grantee's — so each is
/// resolved up front and handed to the sync join.
///
/// Revocation (core §6.4): after the cryptographic join, every status ref
/// (access cert, config cert, warrant; with a link also the manager's config
/// cert and the registration) is checked **fail-closed** through `status` —
/// own-list refs against the local store, foreign refs by authenticated
/// fetch. A revoked bit or an uncheckable ref rejects.
///
/// With a link the result names the owner as `email`, the agent as `grantee`
/// and `actor`, the manager as `manager`, and carries the agent record's
/// scopes. With none, `actor` and `manager` are absent and the result is
/// what it was before links existed.
pub async fn verify_access_with_dns(
    presentation: &str,
    audience: &str,
    discoverer: &impl crate::discovery::Discoverer,
    accepted_fallbacks: &[String],
    status: StatusCtx<'_>,
) -> AccessVerificationResult {
    let chain = match verify_chain_core(presentation, audience, discoverer, accepted_fallbacks, status)
        .await
    {
        Ok(c) => c,
        Err(e) => return AccessVerificationResult::fail(e),
    };

    // Hand the RP the refs it needs for later re-checks (POST /status/check on
    // session activity — bean 6u70); the presentation itself is too short-lived
    // to retain for that.
    let status_refs: Vec<StatusRef> =
        ordered_status_checks(&chain).into_iter().filter_map(|(_, r)| r).collect();
    let (actor, manager) = match chain.manager() {
        Some(m) => (Some(chain.actor().to_string()), Some(m.to_string())),
        None => (None, None),
    };
    let v = chain.access;

    AccessVerificationResult {
        status: "okay".into(),
        email: Some(v.email),
        grantee: Some(v.grantee),
        holder: Some(v.holder.as_str().to_string()),
        scopes: Some(v.scope_entries),
        issuer: Some(v.issuer),
        grantee_issuer: Some(v.grantee_issuer),
        status_refs: if status_refs.is_empty() { None } else { Some(status_refs) },
        actor,
        manager,
        reason: None,
    }
}

/// The same verification as [`verify_access_with_dns`], returning the rich
/// [`browserid_core::device::VerifiedAccess`] (typed holder, scope entries,
/// per-object status refs) instead of the hosted endpoint's response shape.
/// In-process consumers call this; a failed verification is `Err(reason)` —
/// data, not an exceptional condition.
///
/// A managed agent's presentation verifies here too, folded into the same
/// shape: `email` is the owner, `grantee` the agent, the scopes the agent
/// record's, and every one of its status refs has been checked. A consumer
/// that needs the manager calls [`verify_chain_core`].
pub async fn verify_access_core(
    presentation: &str,
    audience: &str,
    discoverer: &impl crate::discovery::Discoverer,
    accepted_fallbacks: &[String],
    status: StatusCtx<'_>,
) -> Result<browserid_core::device::VerifiedAccess, String> {
    verify_chain_core(presentation, audience, discoverer, accepted_fallbacks, status)
        .await
        .map(|c| c.access)
}

/// Read a presentation by type (§6.1 step 1). A string that does not read
/// and is too short to hold a link (fewer than seven parts) is reported as
/// the four-object parser reports it, so those refusals read as they did
/// before links existed.
pub fn parse_presentation(presentation: &str) -> Result<ChainPresentation, String> {
    ChainPresentation::parse(presentation).map_err(|e| {
        let four = if presentation.split('~').count() < 7 {
            browserid_core::device::AccessPresentation::parse(presentation).err()
        } else {
            None
        };
        format!("parse: {}", four.unwrap_or(e))
    })
}

/// Every status check a verified presentation owes
/// ([`VerifiedChain::status_checks`]), labelled, in the order this verifier
/// runs them: access cert, config cert, warrant, then per link the manager's
/// config cert and the registration. A `None` ref is an object that carries
/// none.
pub fn ordered_status_checks(chain: &VerifiedChain) -> Vec<(&'static str, Option<StatusRef>)> {
    let mut checks: Vec<(u8, &'static str, Option<StatusRef>)> = chain
        .status_checks()
        .into_iter()
        .map(|c| {
            let (rank, label) = match c.subject {
                StatusSubject::AccessCert => (0, "access cert"),
                StatusSubject::ConfigCert => (1, "config cert"),
                StatusSubject::Warrant => (2, "warrant"),
                StatusSubject::ManagerConfigCert => (3, "manager config cert"),
                StatusSubject::Registration => (4, "registration"),
            };
            (rank, label, c.status)
        })
        .collect();
    checks.sort_by_key(|c| c.0);
    checks.into_iter().map(|(_, label, r)| (label, r)).collect()
}

/// The full verification behind [`verify_access_with_dns`], returning core's
/// [`VerifiedChain`]: owner, actor, manager (with a link), the innermost
/// record's scope entries, and every status ref — all of them already
/// checked fail-closed here.
///
/// With a link (§6.1 steps 2, 6e, 8) the manager's issuer is resolved like
/// the other two and must be authoritative for the manager's domain, and the
/// registration verifies under the keys that sign the status list at its
/// `status.uri`, resolved as that list's are (`registry_keys`). An issuer or
/// a registry that does not resolve refuses.
pub async fn verify_chain_core(
    presentation: &str,
    audience: &str,
    discoverer: &impl crate::discovery::Discoverer,
    accepted_fallbacks: &[String],
    status: StatusCtx<'_>,
) -> Result<VerifiedChain, String> {
    let pres = parse_presentation(presentation)?;
    let ac = pres.access_cert.claims();
    let email = ac.identity.clone();
    let iss = ac.iss.clone();
    let email_domain = browserid_core::identity::email_domain(&email)
        .ok_or("identity is not an email")?
        .to_string();

    // The GRANTOR's issuer — the config cert's — which may differ from the
    // grantee's (an on-behalf-of warrant where the actor and the identity it
    // speaks for live at different IdPs: e.g. an `@sandmill.org` agent posting
    // as an `@bsky.browserid.me` handle). Core asks the resolver for each
    // issuer separately; resolving only the access cert's, as this path once
    // did, rejected every cross-issuer bundle — including an IdP's own
    // certs — as "not authoritative".
    let cc_iss = pres.config_cert.claims().iss.clone();
    let grantor = pres.warrant.claims().grantor.clone();
    let grantor_domain = browserid_core::identity::email_domain(&grantor)
        .ok_or("warrant grantor is not an email")?
        .to_string();

    // What needs no lookup comes first: the presentation's own signatures,
    // its audience and times, and whether its status lists may be read. Then
    // each issuer in turn, and its certificate as soon as its keys are known:
    // what a stranger makes up is found out by the first lookup.
    pres.check_own(audience).map_err(|e| e.to_string())?;
    check_status_urls(
        [("access cert", ac.status.as_ref()), ("config cert", pres.config_cert.claims().status.as_ref()), ("warrant", pres.warrant.claims().status.as_ref())]
            .into_iter()
            .chain(pres.links.iter().flat_map(|l| {
                [("manager config cert", l.config_cert.claims().status.as_ref()), ("registration", Some(&l.registration.claims().status))]
            })),
        &status,
    )?;

    let (access_key, access_host) =
        resolve_conformant(discoverer, accepted_fallbacks, &email_domain, &iss, |k| pres.access_cert.verify_issuer(k)).await?;
    // Reuse only when the grantor is the SAME identity domain under the SAME
    // issuer; otherwise resolve the grantor's IdP with the same conformance
    // rule applied to the grantor's domain.
    let (config_key, config_host) = if cc_iss == iss && grantor_domain == email_domain {
        pres.config_cert.verify_issuer(&access_key).map_err(|e| e.to_string())?;
        (access_key.clone(), access_host.clone())
    } else {
        resolve_conformant(discoverer, accepted_fallbacks, &grantor_domain, &cc_iss, |k| pres.config_cert.verify_issuer(k)).await?
    };

    // §6.3: each CERT's status authority must be its own issuer (W6-4); the
    // warrant's is signer-chosen and bound by the list-signer rule below, and
    // the registration's is the warrant's (core, §6.1 step 6e).
    check_cert_status_host("access cert", &ac.status, &iss, access_host.as_deref())?;
    check_cert_status_host("config cert", &pres.config_cert.claims().status, &cc_iss, config_host.as_deref())?;

    // Each link: the manager's issuer, authoritative for the manager's
    // domain, and the registry's keys for the registration.
    struct LinkKeys {
        manager_iss: String,
        manager_key: IssuerKeys,
        registry_uri: String,
        registry_key: IssuerKeys,
    }
    let mut links: Vec<LinkKeys> = Vec::with_capacity(pres.links.len());
    for link in &pres.links {
        let manager_domain = browserid_core::identity::email_domain(&link.record.claims().manager)
            .ok_or("agent record manager is not an email")?
            .to_string();
        let manager_iss = link.config_cert.claims().iss.clone();
        let (manager_key, manager_host) =
            resolve_conformant(discoverer, accepted_fallbacks, &manager_domain, &manager_iss, |k| link.config_cert.verify_issuer(k))
                .await
                .map_err(|e| format!("manager: {e}"))?;
        check_cert_status_host("manager config cert", &link.config_cert.claims().status, &manager_iss, manager_host.as_deref())?;
        // §6.3: the registration is signed by whatever signs the status
        // list at its `status.uri`, and verifies under the keys that list
        // verifies under. (Core checks that the URI is the root warrant's
        // and that the registration's `iss` is its host.) The list is
        // fetched: by now everything that names it has been checked.
        let registry_uri = link.registration.claims().status.uri.clone();
        if pres.warrant.claims().status.as_ref().is_none_or(|s| s.uri != registry_uri) {
            return Err("registration: its status list is not the manager grant's".into());
        }
        let registry_key = registry_keys(&registry_uri, discoverer, &status)
            .await
            .map_err(|e| format!("registration: the registry at {registry_uri} did not resolve: {e}"))?;
        links.push(LinkKeys { manager_iss, manager_key, registry_uri, registry_key });
    }

    let v = pres
        .verify(
            audience,
            |req_iss| {
                if req_iss == iss {
                    Ok(access_key.clone())
                } else if req_iss == cc_iss {
                    Ok(config_key.clone())
                } else if let Some(l) = links.iter().find(|l| l.manager_iss == req_iss) {
                    Ok(l.manager_key.clone())
                } else {
                    Err(browserid_core::Error::InvalidProvisioning(format!("issuer '{req_iss}' not authoritative")))
                }
            },
            |registry_host, status_uri| {
                links
                    .iter()
                    .find(|l| l.registry_uri == status_uri)
                    .map(|l| l.registry_key.clone())
                    .ok_or_else(|| {
                        browserid_core::Error::InvalidProvisioning(format!(
                            "registry '{registry_host}' not resolved for {status_uri}"
                        ))
                    })
            },
        )
        .map_err(|e| e.to_string())?;

    // Every status authority, fail-closed (§6.3, §6.1 step 8): three with no
    // link, five with one.
    for (label, r) in ordered_status_checks(&v) {
        let Some(r) = r else { continue };
        let revoked = if r.uri == status.own_uri {
            (status.is_own_revoked)(r.idx)
        } else {
            check_foreign_status(&r, discoverer, status.cache, status.allow_private_hosts).await
        };
        match revoked {
            Ok(false) => {}
            Ok(true) => return Err(format!("{label} revoked")),
            Err(e) => return Err(format!("{label} status unavailable (fail-closed): {e}")),
        }
    }

    Ok(v)
}
