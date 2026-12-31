//! The manager side of managed agents (protocol §5, §7.7; registry-api-v1
//! §5.7), mirroring `AgentManager` in `@browserid-ng/agent`.
//!
//! An owner grants a **manager** a warrant carrying `manage:agents`. The
//! manager then connects agents with no further approval at the owner's
//! wallet:
//!
//! 1. [`Manager::register`] → `POST {registry}/api/v1/agents/register`,
//!    signed with the manager's AUTHENTICATION cert key. The owner's registry
//!    returns a signed registration, which carries the agent's revocation bit.
//! 2. [`Manager::sign_record`] → an agent record for one audience, signed
//!    with the manager's CONFIG key, naming the manager grant it derives from
//!    and narrowing that grant's scopes. Short-lived: reissue it.
//! 3. [`Manager::bundle_for`] → the five objects the agent holds for that
//!    audience, for [`crate::DeviceAgent::add_managed_grant`].
//!
//! Neither key leaves the process; only signed objects cross the wire.

use std::collections::HashMap;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{Duration, Utc};

use browserid_core::chain::{
    check_passable, object_hash, AgentRecord, AgentRegistration, AGENT_RECORD_VALIDITY_HOURS,
};
use browserid_core::device::{DeviceCert, HolderMatcher, Purpose, ScopeEntry, Warrant};
use browserid_core::identity::identity_eq;
use browserid_core::KeyPair;

use crate::{AgentError, Result};

const REGISTER_PATH: &str = "/api/v1/agents/register";
const RETIRE_PATH: &str = "/api/v1/agents/retire";
/// Largest answer of a registry that is read.
const ANSWER_MAX: usize = 64 * 1024;
const REQUEST_PROOF_TYP: &str = "browserid-registry-proof-v1";

/// A registry-api-v1 §4.4 request proof, signed by `key`: a compact JWS
/// (`typ: browserid-registry-proof-v1`, `kid` = base64url(SHA-256(typed
/// public key))) over `{ htm, htu, iat, jti, bh }`, `bh` the base64url
/// SHA-256 of the exact body bytes (absent with no body).
pub fn request_proof(key: &KeyPair, method: &str, htu: &str, body: Option<&str>) -> String {
    let pk = key.public_key();
    let header = serde_json::json!({
        "alg": pk.algorithm().jws_alg(),
        "typ": REQUEST_PROOF_TYP,
        "kid": pk.kid(),
    });
    let mut claims = serde_json::json!({
        "htm": method,
        "htu": htu,
        "iat": Utc::now().timestamp(),
        "jti": format!("{}{}{}", crate::random_hex(), crate::random_hex(), crate::random_hex()),
    });
    if let Some(body) = body {
        // `object_hash` is `sha256:<base64url>` of the bytes: `bh` is the
        // same digest without the prefix.
        let hash = object_hash(body);
        claims["bh"] = serde_json::json!(hash.trim_start_matches("sha256:"));
    }
    let message = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let signature = URL_SAFE_NO_PAD.encode(key.sign(message.as_bytes()));
    format!("{message}.{signature}")
}

/// The registry's public origin: lowercase scheme and host, default port
/// dropped (registry-api-v1 §4.4: what a proof's `htu` builds on).
fn origin_of(registry_base_url: &str) -> Result<String> {
    let url = reqwest::Url::parse(registry_base_url).map_err(|e| {
        AgentError::InvalidCredential(format!("registry '{registry_base_url}' is not a URL: {e}"))
    })?;
    Ok(url.origin().ascii_serialization())
}

/// What [`Manager::sign_record`] signs.
pub struct RecordRequest<'a> {
    pub audience: &'a str,
    /// The agent: must be the registration's grantee.
    pub agent_identity: &'a str,
    /// The agent's holder, or a matcher covering it: the record's one
    /// binding entry.
    pub holder: HolderMatcher,
    /// The entries passed on: narrowed from the manager grant's, or equal.
    pub scopes: Vec<ScopeEntry>,
    pub registration: &'a AgentRegistration,
    /// `None`: 24 hours, the reference life. Reissue before it runs out.
    pub validity: Option<Duration>,
}

/// A manager: holds its own device credential and the manager grants owners
/// gave it, registers agents at the owners' registries, and signs their
/// agent records.
pub struct Manager {
    allow_private_hosts: bool,
    identity: String,
    auth_key: KeyPair,
    auth_cert: DeviceCert,
    config_key: KeyPair,
    config_cert: DeviceCert,
    /// (grantor, audience) → (the manager grant, the owner's config cert). A
    /// manager usually serves many owners at one audience, so the owner is
    /// part of the key; the newest grant for a pair replaces the older.
    grants: HashMap<(String, String), (Warrant, DeviceCert)>,
}

impl std::fmt::Debug for Manager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Manager")
            .field("identity", &self.identity)
            .field("grants", &self.grants.len())
            .finish_non_exhaustive()
    }
}

impl Manager {
    /// From the manager's own device credential: its authentication cert and
    /// key (signs the registry calls) and its config (authorization) cert and
    /// key (signs agent records). The manager identity is the auth cert's
    /// first; see [`Self::for_identity`] when the certs name several.
    pub fn new(
        auth_key: KeyPair,
        auth_cert: &str,
        config_key: KeyPair,
        config_cert: &str,
    ) -> Result<Self> {
        Self::build(None, auth_key, auth_cert, config_key, config_cert)
    }

    /// As [`Self::new`], acting as `identity`, which both certs must cover.
    pub fn for_identity(
        identity: &str,
        auth_key: KeyPair,
        auth_cert: &str,
        config_key: KeyPair,
        config_cert: &str,
    ) -> Result<Self> {
        Self::build(Some(identity), auth_key, auth_cert, config_key, config_cert)
    }

    fn build(
        identity: Option<&str>,
        auth_key: KeyPair,
        auth_cert: &str,
        config_key: KeyPair,
        config_cert: &str,
    ) -> Result<Self> {
        let bad = |m: String| AgentError::InvalidCredential(m);
        let auth_cert =
            DeviceCert::parse(auth_cert).map_err(|e| bad(format!("bad auth cert: {e}")))?;
        let config_cert =
            DeviceCert::parse(config_cert).map_err(|e| bad(format!("bad config cert: {e}")))?;
        if auth_cert.purpose() != Purpose::Authentication {
            return Err(bad("the auth cert must be an authentication cert".into()));
        }
        if config_cert.purpose() != Purpose::Authorization {
            return Err(bad("the config cert must be an authorization cert".into()));
        }
        if auth_cert.public_key() != &auth_key.public_key() {
            return Err(bad("the auth cert does not certify the held auth key".into()));
        }
        if config_cert.public_key() != &config_key.public_key() {
            return Err(bad("the config cert does not certify the held config key".into()));
        }
        let identity = match identity {
            Some(id) => id.to_string(),
            None => auth_cert
                .claims()
                .identities
                .first()
                .cloned()
                .ok_or_else(|| bad("the auth cert has no identity".into()))?,
        };
        if !auth_cert.authorizes_identity(&identity) {
            return Err(bad(format!("the auth cert does not authorize '{identity}'")));
        }
        // What a verifier asks of the cert behind an agent record.
        if !config_cert.authorizes_grantor(&identity) {
            return Err(bad(format!("the config cert does not authorize '{identity}'")));
        }
        Ok(Self {
            allow_private_hosts: false,
            identity,
            auth_key,
            auth_cert,
            config_key,
            config_cert,
            grants: HashMap::new(),
        })
    }

    /// The manager identity: the grantee of the grants it holds.
    pub fn identity(&self) -> &str {
        &self.identity
    }

    /// Hold a manager grant and the owner's config cert that signed it (the
    /// `warrant~owner_config_cert` pair an ordinary delegated grant arrives
    /// as). Returns `(grantor, audience)`. Refuses a warrant that cannot be
    /// passed on (protocol §5, core's `check_passable`), one that does not
    /// name this manager or cover its holder, and one the cert did not sign.
    pub fn add_grant(&mut self, warrant: &str, owner_config_cert: &str) -> Result<(String, String)> {
        let bad = |m: String| AgentError::InvalidWarrant(m);
        let warrant = Warrant::parse(warrant).map_err(|e| bad(e.to_string()))?;
        let owner_config_cert = DeviceCert::parse(owner_config_cert)
            .map_err(|e| bad(format!("owner config cert: {e}")))?;
        let wc = warrant.claims();
        check_passable(wc).map_err(|e| bad(e.to_string()))?;
        if !identity_eq(&wc.grantee, &self.identity) {
            return Err(bad(format!(
                "manager grant grantee is '{}', this manager is '{}'",
                wc.grantee, self.identity
            )));
        }
        // check_passable required exactly one holder entry.
        if !wc.holder_matcher().is_some_and(|m| m.matches(self.config_cert.holder())) {
            return Err(bad("manager grant holder does not cover this manager's holder".into()));
        }
        warrant.verify(owner_config_cert.public_key()).map_err(|e| {
            bad(format!("manager grant not signed by the owner config cert's key: {e}"))
        })?;
        let key = (wc.grantor.clone(), wc.audience.clone());
        self.grants.insert(key.clone(), (warrant, owner_config_cert));
        Ok(key)
    }

    /// `(grantor, audience)` of every grant held.
    pub fn grants(&self) -> Vec<(&str, &str)> {
        self.grants.keys().map(|(g, a)| (g.as_str(), a.as_str())).collect()
    }

    /// The grant for `audience` from `grantor`; with no grantor, the only
    /// grant held for that audience.
    fn grant(&self, audience: &str, grantor: Option<&str>) -> Result<&(Warrant, DeviceCert)> {
        let mut held = self.grants.iter().filter(|((g, a), _)| {
            a == audience && grantor.map_or(true, |want| identity_eq(g, want))
        });
        let Some((_, first)) = held.next() else {
            return Err(AgentError::NoWarrant { audience: audience.to_string() });
        };
        if held.next().is_some() {
            return Err(AgentError::InvalidWarrant(format!(
                "several owners' manager grants are held for {audience}: name the grantor"
            )));
        }
        Ok(first)
    }

    /// For local development and tests: registries at private addresses and
    /// over plain HTTP too. Without it the manager asks public `https` hosts
    /// only, and follows no redirect: owners write the registry's address.
    #[must_use]
    pub fn allow_private_hosts(mut self) -> Self {
        self.allow_private_hosts = true;
        self
    }

    /// POST on the manager's lane (registry-api-v1 §5.7): no session; the
    /// body carries the auth cert as `device_cert`, and the `Proof` header
    /// (§4.4, with `bh` over these exact body bytes) is signed by that cert's
    /// key.
    async fn post(
        &self,
        registry_base_url: &str,
        path: &str,
        mut payload: serde_json::Value,
    ) -> Result<serde_json::Value> {
        let url = format!("{}{path}", origin_of(registry_base_url)?);
        payload["device_cert"] = serde_json::json!(self.auth_cert.encoded());
        let body = payload.to_string();
        let proof = request_proof(&self.auth_key, "POST", &url, Some(&body));
        let (status, answer) = browserid_verifier::fetch::post_json(&url, &[("proof", &proof)], body, ANSWER_MAX, self.allow_private_hosts)
            .await
            .map_err(AgentError::RegistryUnreachable)?;
        let value: serde_json::Value = serde_json::from_slice(&answer).unwrap_or_default();
        if !(200..300).contains(&status) {
            let reason = ["error", "reason", "error_description"]
                .iter()
                .filter_map(|k| value[*k].as_str())
                .collect::<Vec<_>>()
                .join(": ");
            return Err(AgentError::Registry {
                status,
                reason: if reason.is_empty() { "no reason given".into() } else { reason },
            });
        }
        Ok(value)
    }

    /// Register `agent_identity` under the manager grant held for `audience`,
    /// at the owner's registry (`registry_base_url`: the host of the grant's
    /// `status.uri`). A registration is per (owner, manager, agent), not per
    /// audience: one serves every grant from that owner whose status list is
    /// the same, and registering again returns the same one.
    ///
    /// When grants from several owners are held for the audience, use
    /// [`Self::register_under`].
    pub async fn register(
        &self,
        registry_base_url: &str,
        audience: &str,
        agent_identity: &str,
    ) -> Result<AgentRegistration> {
        self.register_inner(registry_base_url, None, audience, agent_identity, false).await
    }

    /// [`Self::register`], under the grant from `grantor`.
    pub async fn register_under(
        &self,
        registry_base_url: &str,
        grantor: &str,
        audience: &str,
        agent_identity: &str,
    ) -> Result<AgentRegistration> {
        self.register_inner(registry_base_url, Some(grantor), audience, agent_identity, false).await
    }

    /// [`Self::register_under`], for an agent the owner is connecting now:
    /// one whose registration was revoked or retired gets a new one, which
    /// the other calls refuse (`409 agent_revoked`). Never call it only to
    /// look: it would undo the owner's cut-off.
    pub async fn register_again_under(
        &self,
        registry_base_url: &str,
        grantor: &str,
        audience: &str,
        agent_identity: &str,
    ) -> Result<AgentRegistration> {
        self.register_inner(registry_base_url, Some(grantor), audience, agent_identity, true).await
    }

    async fn register_inner(
        &self,
        registry_base_url: &str,
        grantor: Option<&str>,
        audience: &str,
        agent_identity: &str,
        renew: bool,
    ) -> Result<AgentRegistration> {
        let (grant, _) = self.grant(audience, grantor)?;
        let mut payload = serde_json::json!({ "warrant": grant.encoded(), "agent": agent_identity });
        if renew {
            payload["renew"] = serde_json::json!(true);
        }
        let value = self.post(registry_base_url, REGISTER_PATH, payload).await?;
        let encoded = value["registration"].as_str().ok_or_else(|| AgentError::Registry {
            status: 200,
            reason: "the response carries no registration".into(),
        })?;
        let registration = AgentRegistration::parse(encoded)?;
        check_registration(&registration, grant, agent_identity)?;
        Ok(registration)
    }

    /// Retire a registration this manager made. Final for that registration:
    /// the agent is cut off under this manager at every audience, until it is
    /// registered again ([`Self::register_again_under`]).
    pub async fn retire(&self, registry_base_url: &str, grantor: &str, agent: &str) -> Result<()> {
        self.post(
            registry_base_url,
            RETIRE_PATH,
            serde_json::json!({ "grantor": grantor, "manager": self.identity, "agent": agent }),
        )
        .await
        .map(|_| ())
    }

    /// Sign the agent record for one agent at one audience, with the
    /// manager's config key. The owner is the registration's grantor; owner,
    /// manager, audience, `parent` and `status` are taken from the grant and
    /// the registration. Refuses scopes that do not narrow the manager
    /// grant's (core's `check_narrowing`: each scope string appears in the
    /// grant, `manage:agents` is never passed on, a parameter the grant
    /// carries is present and equal or stricter).
    pub fn sign_record(&self, req: RecordRequest<'_>) -> Result<AgentRecord> {
        let (grant, _) = self.grant(req.audience, Some(&req.registration.claims().grantor))?;
        check_registration(req.registration, grant, req.agent_identity)?;
        Ok(AgentRecord::create(
            grant,
            req.registration,
            req.holder,
            req.scopes,
            req.validity.unwrap_or_else(|| Duration::hours(AGENT_RECORD_VALIDITY_HOURS)),
            &self.config_key,
        )?)
    }

    /// The five objects an agent holds for `audience`, tilde-joined in bundle
    /// order, for [`crate::DeviceAgent::add_managed_grant`]:
    /// `agent_record~manager_config_cert~registration~manager_grant~owner_config_cert`.
    pub fn bundle_for(
        &self,
        audience: &str,
        record: &AgentRecord,
        registration: &AgentRegistration,
    ) -> Result<String> {
        let rc = record.claims();
        let (grant, owner_config_cert) = self.grant(audience, Some(&rc.grantor))?;
        if rc.parent != object_hash(grant.encoded()) {
            return Err(AgentError::InvalidManagedGrant(
                "the agent record's parent is not the manager grant held for this audience (sign a fresh record)".into(),
            ));
        }
        check_registration(registration, grant, &rc.grantee)?;
        Ok([
            record.encoded(),
            self.config_cert.encoded(),
            registration.encoded(),
            grant.encoded(),
            owner_config_cert.encoded(),
        ]
        .join("~"))
    }
}

/// A registration against the grant it is used under and the agent it is
/// for. (Its signature is the verifier's to check.)
fn check_registration(
    registration: &AgentRegistration,
    grant: &Warrant,
    agent_identity: &str,
) -> Result<()> {
    let bad = |m: String| AgentError::InvalidManagedGrant(format!("registration: {m}"));
    let (r, g) = (registration.claims(), grant.claims());
    if !identity_eq(&r.grantor, &g.grantor) {
        return Err(bad("grantor is not the manager grant's".into()));
    }
    if !identity_eq(&r.manager, &g.grantee) {
        return Err(bad("manager is not the manager grant's grantee".into()));
    }
    if !identity_eq(&r.grantee, agent_identity) {
        return Err(bad(format!("is for '{}', not '{agent_identity}'", r.grantee)));
    }
    if g.status.as_ref().map(|s| s.uri.as_str()) != Some(r.status.uri.as_str()) {
        return Err(bad("status.uri is not the manager grant's".into()));
    }
    Ok(())
}
