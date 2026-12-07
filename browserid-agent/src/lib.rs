//! Headless browserid client for agents (device-cert model).
//!
//! An agent is a *device* holding an IdP-issued AGENT DEVICE CERT
//! (`purpose=authentication`, carrying an opaque holder) that certifies its device key.
//! It signs an access request with the device key, POSTs the IdP's
//! `/access/mint`, and receives a short-lived access cert for a fresh key. To
//! present at an RP it assembles `access_cert~assertion~warrant~config_cert`,
//! using a held user-config-cert-signed warrant (+ the config cert) per
//! audience.
//!
//! ```no_run
//! # async fn demo() -> Result<(), browserid_agent::AgentError> {
//! use browserid_agent::{DeviceCredential, DeviceAgent};
//!
//! let credential = DeviceCredential::load("device-credential.json")?;
//! let mut agent = DeviceAgent::new(credential)?;
//! // Hold a warrant obtained from the principal via the consent flow.
//! // agent.add_grant(warrant_jws, config_cert_jws)?;
//! let bundle = agent.assertion_for("https://api.example.com").await?;
//! # Ok(()) }
//! ```

use base64::Engine;
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};

use browserid_core::device::{
    AccessCert, AccessPresentation, AccessRequest, DeviceCert, Holder, Warrant as DeviceWarrant,
};
use browserid_core::{Assertion, KeyPair};

/// Default validity for assertions minted by [`DeviceAgent::assertion_for`]
pub const ASSERTION_VALIDITY_MINUTES: i64 = 5;

/// Re-mint the access cert when it expires within this margin.
const ACCESS_REFRESH_MARGIN_SECONDS: i64 = 60;

#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("IdP rejected the request ({status}): {reason}")]
    Idp { status: u16, reason: String },

    #[error("browserid error: {0}")]
    Core(#[from] browserid_core::Error),

    #[error("invalid credential: {0}")]
    InvalidCredential(String),

    #[error("invalid stored identity: {0}")]
    InvalidStored(String),

    #[error("no warrant for audience {audience} — ask your principal to approve one (spec §6)")]
    NoWarrant { audience: String },

    #[error("invalid warrant: {0}")]
    InvalidWarrant(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("provisioning denied by the user")]
    ProvisionDenied,

    #[error("provisioning request expired before approval")]
    ProvisionExpired,

    #[error("provisioning failed: {0}")]
    ProvisionFailed(String),
}

type Result<T> = std::result::Result<T, AgentError>;

/// The `<idp-domain>` a request must target — the IdP URL's host (with port).
fn url_host(url: &str) -> &str {
    let after_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    after_scheme.split('/').next().unwrap_or(after_scheme)
}

// ===========================================================================
// Paired provisioning — the merged one-approval bootstrap.
// ===========================================================================

/// A warrant grant to bundle into the provisioning approval (merged flow):
/// the user's single consent covers the device cert AND one warrant per grant.
#[derive(Clone, Debug, Serialize)]
pub struct GrantRequest {
    pub audience: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
}

/// HTTP client without platform proxy detection — `Client::new()` blocks ~11s
/// inside macOS system-proxy lookup, which made every CLI operation (e.g.
/// `mingo login`) crawl (browserid-ng bean 7g2q). Panics on TLS-init failure,
/// exactly like `Client::new()`.
fn no_proxy_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("failed to build HTTP client")
}

/// A pairing in flight. Show [`Self::verification_uri_complete`] (plus
/// `user_code` / `fingerprint` for cross-device confirmation) to the human,
/// then [`Self::wait`] for the single pickup.
pub struct PendingProvision {
    http: reqwest::Client,
    broker: String,
    device_key: KeyPair,
    pub code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub fingerprint: String,
    pub interval_seconds: u64,
    pub expires_in_seconds: u64,
}

/// The pickup: the device credential plus any warrants approved in the same
/// consent — `(audience, "warrant~config_cert")` per grant.
pub struct Provisioned {
    pub credential: DeviceCredential,
    pub grants: Vec<(String, String)>,
    /// Two-stage approval (agent flows v2): the human approved the IDENTITY
    /// but declined the permissions — the credential is real, `grants` is
    /// empty, and this says why. Ask again later with a warrant request.
    pub grants_denied: Option<String>,
}

impl Provisioned {
    /// A ready [`DeviceAgent`] holding every delivered grant.
    pub fn into_agent(self) -> Result<DeviceAgent> {
        let mut agent = DeviceAgent::new(self.credential)?;
        for (_audience, tail) in &self.grants {
            let (warrant, config_cert) = tail.split_once('~').ok_or_else(|| {
                AgentError::InvalidWarrant("grant is not `warrant~config_cert`".into())
            })?;
            agent.add_grant(warrant, config_cert)?;
        }
        Ok(agent)
    }
}

/// Start a paired provisioning request at `broker` (merged one-approval flow):
/// generates the device keypair locally, sends only the public key + the
/// requested `handle` (`None` = an **as-you** service/agent: it holds the
/// approving identity itself, isolated by its holder), a `namespace` hint
/// (`agents` default, `services` for a service), and the warrant `grants` to
/// approve in the same consent. The private key never leaves this process.
///
/// `label` suggests the agent's display NAME (the human confirms or changes
/// it on the naming screen); `message` is the agent's own account of why it
/// wants the bundled grants — quoted on the permission screen, unverified.
///
/// `grantor` pins who the bundled warrants attribute to (t1jp): `None` (or
/// `"*"`) lets the approver choose which of their identities delegates;
/// `"self"` pins the minted agent identity itself (grantor == grantee — the
/// agent acts as itself, never attributed to the human); a concrete email
/// requires that identity. An unsatisfiable or contradictory pin fails at
/// request or approval time — it is never silently substituted.
pub async fn request_provision(
    broker: &str,
    handle: Option<&str>,
    namespace: Option<&str>,
    grants: &[GrantRequest],
    label: Option<&str>,
    message: Option<&str>,
    grantor: Option<&str>,
) -> Result<PendingProvision> {
    let http = no_proxy_client();
    let device_key = KeyPair::generate();
    let mut body = serde_json::json!({
        "provisioning_pubkey": device_key.public_key().to_typed(),
        "grants": grants,
    });
    if let Some(h) = handle {
        body["requested_handles"] = serde_json::json!({ "names": [h] });
    }
    if let Some(ns) = namespace {
        body["namespace"] = serde_json::json!(ns);
    }
    if let Some(l) = label {
        body["label"] = serde_json::json!(l);
    }
    if let Some(m) = message {
        body["message"] = serde_json::json!(m);
    }
    if let Some(g) = grantor {
        body["grantor"] = serde_json::json!(g);
    }
    let broker = broker.trim_end_matches('/').to_string();
    let response = http
        .post(format!("{broker}/agent-provision/request"))
        .json(&body)
        .send()
        .await?;
    let status = response.status();
    let value: serde_json::Value = response.json().await.unwrap_or_default();
    if !status.is_success() || value["success"] != serde_json::Value::Bool(true) {
        return Err(AgentError::Idp {
            status: status.as_u16(),
            reason: value["reason"].as_str().unwrap_or("no reason given").to_string(),
        });
    }
    let field = |k: &str| -> Result<String> {
        value[k]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| AgentError::InvalidStored(format!("provision response missing {k}")))
    };
    Ok(PendingProvision {
        http,
        broker,
        device_key,
        code: field("code")?,
        user_code: field("user_code")?,
        verification_uri: field("verification_uri")?,
        verification_uri_complete: field("verification_uri_complete")?,
        fingerprint: field("fingerprint")?,
        interval_seconds: value["interval"].as_u64().unwrap_or(5),
        expires_in_seconds: value["expires_in"].as_u64().unwrap_or(900),
    })
}

impl PendingProvision {
    /// Poll until the human resolves the approval, then return the single
    /// pickup: the device credential + any same-consent warrants.
    pub async fn wait(self) -> Result<Provisioned> {
        let url = format!("{}/agent-provision/poll", self.broker);
        let interval = std::time::Duration::from_secs(self.interval_seconds.max(1));
        loop {
            let response = self
                .http
                .post(&url)
                .json(&serde_json::json!({ "code": self.code }))
                .send()
                .await?;
            let status = response.status();
            let value: serde_json::Value = response.json().await.unwrap_or_default();
            match value["status"].as_str() {
                Some("pending") => {
                    tokio::time::sleep(interval).await;
                    continue;
                }
                Some("denied") => return Err(AgentError::ProvisionDenied),
                Some("expired") => return Err(AgentError::ProvisionExpired),
                Some("failed") => {
                    return Err(AgentError::ProvisionFailed(
                        value["reason"].as_str().unwrap_or("no reason given").to_string(),
                    ))
                }
                Some("completed") => {
                    let cred = &value["credential"];
                    let field = |k: &str| -> Result<String> {
                        cred[k].as_str().map(str::to_string).ok_or_else(|| {
                            AgentError::InvalidStored(format!("poll credential missing {k}"))
                        })
                    };
                    let credential = DeviceCredential {
                        device_key: stored_key(&self.device_key),
                        agent_device_cert: field("device_cert")?,
                        idp: field("idp")?,
                        access_mint: cred["access_mint"].as_str().map(str::to_string),
                        identity: cred["identity"].as_str().map(str::to_string),
                    };
                    let grants = value["grants"]
                        .as_array()
                        .map(|gs| {
                            gs.iter()
                                .filter_map(|g| {
                                    Some((
                                        g["audience"].as_str()?.to_string(),
                                        g["warrant"].as_str()?.to_string(),
                                    ))
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    let grants_denied = value["grants_denied"].as_str().map(str::to_string);
                    return Ok(Provisioned { credential, grants, grants_denied });
                }
                // Slow-down or transient shape — retry unless the server says
                // the code is gone.
                _ if status.as_u16() == 410 => return Err(AgentError::ProvisionExpired),
                _ if status.is_client_error() && status.as_u16() != 429 => {
                    return Err(AgentError::Idp {
                        status: status.as_u16(),
                        reason: value["reason"].as_str().unwrap_or("no reason given").to_string(),
                    })
                }
                _ => {
                    tokio::time::sleep(interval).await;
                    continue;
                }
            }
        }
    }
}

// ===========================================================================
// Device-cert model — the headless agent path.
// ===========================================================================

const STORED_KEY_PREFIX: &str = "mldsa44:";

/// A device key in the form a credential stores it: `mldsa44:<base64url
/// seed>`. The seed is the secret; treat the string as one.
pub fn stored_key(key: &KeyPair) -> String {
    format!(
        "{STORED_KEY_PREFIX}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.secret_bytes())
    )
}

/// The device-cert credential a headless agent holds: its own device key plus
/// the IdP-signed agent device cert that certifies it, plus the IdP that mints
/// access certs for it. The device key never leaves the process; only signed
/// access requests cross the wire.
#[derive(Clone, Serialize, Deserialize)]
pub struct DeviceCredential {
    /// The agent's device key in its stored form, `mldsa44:<base64url seed>`
    /// ([`stored_key`]): the same string `@browserid-ng/agent` writes.
    pub device_key: String,
    /// The IdP-signed agent device cert (encoded JWS)
    pub agent_device_cert: String,
    /// IdP base URL, e.g. `https://browserid.me`
    pub idp: String,
    /// Full access-mint URL when the IdP's differs from `<idp>/access/mint`
    /// (primaries publish arbitrary paths via discovery).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_mint: Option<String>,
    /// The identity this agent acts as. A cert naming the BASE identity
    /// authorizes its `+tag` sub-addresses (RFC subaddressing is a protocol
    /// rule), so the cert alone no longer pins the identity. Absent → the
    /// cert's first identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
}

impl std::fmt::Debug for DeviceCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceCredential")
            .field("device_key", &"<redacted>")
            .field("idp", &self.idp)
            .finish_non_exhaustive()
    }
}

impl DeviceCredential {
    pub fn load(path: impl AsRef<std::path::Path>) -> Result<Self> {
        Ok(serde_json::from_str(&std::fs::read_to_string(path)?)?)
    }

    fn device_keypair(&self) -> Result<KeyPair> {
        // A bare value is a protocol v1 (Ed25519) seed: refused, never
        // reinterpreted as an ML-DSA one.
        let b64 = self.device_key.trim().strip_prefix(STORED_KEY_PREFIX).ok_or_else(|| {
            AgentError::InvalidCredential(
                "device_key is not an mldsa44 key (a protocol v1 credential?): provision again".into(),
            )
        })?;
        let seed = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(b64)
            .map_err(|e| AgentError::InvalidCredential(format!("bad device_key: {e}")))?;
        KeyPair::from_seed(&seed)
            .map_err(|e| AgentError::InvalidCredential(format!("bad device key: {e}")))
    }

    fn device_cert(&self) -> Result<DeviceCert> {
        DeviceCert::parse(&self.agent_device_cert)
            .map_err(|e| AgentError::InvalidCredential(format!("bad agent_device_cert: {e}")))
    }
}

/// A fresh access key + the IdP-minted access cert over it.
struct AccessSession {
    key: KeyPair,
    cert: AccessCert,
}

/// A headless device-cert agent. Holds the device key + agent device cert, a
/// cached short-lived access cert (re-minted near expiry), and per-audience
/// config-cert-signed warrants (+ the config cert) needed to present at an RP.
pub struct DeviceAgent {
    http: reqwest::Client,
    credential: DeviceCredential,
    idp_domain: String,
    device_key: KeyPair,
    device_cert: DeviceCert,
    email: String,
    holder: Holder,
    // Access certs by audience slot. Unmanaged identities always use the ""
    // slot (one shared, audience-free cert — the mint stays RP-blind). A
    // MANAGED identity (device cert `managed: true`, spec §4.7) mints per
    // audience so the IdP can scope each cert.
    access: std::collections::HashMap<String, AccessSession>,
    /// audience → (warrant signed by the user's config cert, that config cert)
    grants: std::collections::HashMap<String, (DeviceWarrant, DeviceCert)>,
}

impl std::fmt::Debug for DeviceAgent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceAgent")
            .field("idp", &self.credential.idp)
            .field("email", &self.email)
            .finish_non_exhaustive()
    }
}

impl DeviceAgent {
    /// Build from a device credential. The identity + holder are read from the
    /// (signed) agent device cert, never from client metadata.
    pub fn new(credential: DeviceCredential) -> Result<Self> {
        let device_key = credential.device_keypair()?;
        let device_cert = credential.device_cert()?;
        if device_cert.public_key() != &device_key.public_key() {
            return Err(AgentError::InvalidCredential(
                "device cert does not certify the held device key".into(),
            ));
        }
        let email = match credential.identity.clone() {
            Some(id) => {
                if !device_cert.authorizes_identity(&id) {
                    return Err(AgentError::InvalidCredential(format!(
                        "device cert does not authorize the credential identity '{id}'"
                    )));
                }
                id
            }
            None => device_cert
                .claims()
                .identities
                .first()
                .cloned()
                .ok_or_else(|| AgentError::InvalidCredential("device cert has no identity".into()))?,
        };
        let holder = device_cert.holder().clone();
        let idp_domain = url_host(&credential.idp).to_string();
        Ok(Self {
            http: no_proxy_client(),
            credential,
            idp_domain,
            device_key,
            device_cert,
            email,
            holder,
            access: std::collections::HashMap::new(),
            grants: std::collections::HashMap::new(),
        })
    }

    pub fn email(&self) -> &str {
        &self.email
    }

    /// Hold a config-cert-signed warrant (obtained from the principal via the
    /// warrant consent flow) plus the config cert that signed it. Returns the
    /// audience it covers. Rejects a warrant naming a different identity, a
    /// holder matcher that doesn't cover this agent's holder, or a config cert
    /// that didn't sign the warrant.
    pub fn add_grant(&mut self, warrant_encoded: &str, config_cert_encoded: &str) -> Result<String> {
        let warrant = DeviceWarrant::parse(warrant_encoded)
            .map_err(|e| AgentError::InvalidWarrant(e.to_string()))?;
        let config_cert = DeviceCert::parse(config_cert_encoded)
            .map_err(|e| AgentError::InvalidWarrant(format!("config cert: {e}")))?;
        let wc = warrant.claims();
        // This agent is the grant's GRANTEE (the actor that mints the access cert
        // and signs); the warrant's grantee must be the identity it presents as.
        if wc.grantee != self.email {
            return Err(AgentError::InvalidWarrant(format!(
                "warrant grantee is '{}', this identity is '{}'",
                wc.grantee, self.email
            )));
        }
        // An agent PRESENTS its grants (operation P), so only a holder-bound
        // record is usable here — a connection-bound record is admission-only.
        let Some(matcher) = wc.holder_matcher() else {
            return Err(AgentError::InvalidWarrant(
                "warrant is not holder-bound (admission-only records cannot be presented)".into(),
            ));
        };
        if !matcher.matches(&self.holder) {
            return Err(AgentError::InvalidWarrant(
                "warrant holder matcher does not cover this agent's holder".into(),
            ));
        }
        // The config cert must actually have signed this warrant.
        warrant
            .verify(config_cert.public_key())
            .map_err(|e| AgentError::InvalidWarrant(format!("warrant not signed by config cert: {e}")))?;
        let audience = wc.audience.clone();
        self.grants.insert(audience.clone(), (warrant, config_cert));
        Ok(audience)
    }

    /// Audiences this agent currently holds a warrant for.
    pub fn warranted_audiences(&self) -> Vec<&str> {
        self.grants.keys().map(String::as_str).collect()
    }

    /// Whether this identity is managed (device cert `managed: true`, §4.7).
    pub fn is_managed(&self) -> bool {
        self.device_cert.claims().managed == Some(true)
    }

    /// The access-cert cache slot for `audience`: managed identities key per
    /// audience; unmanaged share one audience-free cert.
    fn aud_key(&self, audience: Option<&str>) -> String {
        if self.is_managed() {
            audience.unwrap_or("").to_string()
        } else {
            String::new()
        }
    }

    /// Mint (or re-mint) an access cert: generate a fresh access key, sign an
    /// access request with the device key, POST the IdP's `/access/mint`.
    /// For a MANAGED identity the request names `audience` (spec §4.2) so the
    /// IdP can scope the cert; unmanaged requests stay audience-free.
    pub async fn mint(&mut self, audience: Option<&str>) -> Result<()> {
        let access_key = KeyPair::generate();
        let jti = format!("{}{}", random_hex(), random_hex());
        let request = match audience.filter(|_| self.is_managed()) {
            Some(aud) => AccessRequest::create_for_audience(
                &self.idp_domain,
                &self.email,
                self.holder.clone(),
                &access_key.public_key(),
                &jti,
                aud,
                &self.device_key,
            )?,
            None => AccessRequest::create(
                &self.idp_domain,
                &self.email,
                self.holder.clone(),
                &access_key.public_key(),
                &jti,
                &self.device_key,
            )?,
        };
        let mint_url = self
            .credential
            .access_mint
            .clone()
            .unwrap_or_else(|| format!("{}/access/mint", self.credential.idp.trim_end_matches('/')));
        let response = self
            .http
            .post(mint_url)
            .json(&serde_json::json!({
                "device_cert": self.device_cert.encoded(),
                "access_request": request.encoded(),
            }))
            .send()
            .await?;
        let status = response.status();
        let value: serde_json::Value = response.json().await.unwrap_or_default();
        // Success = HTTP ok + an access cert in the body. IdP response shapes
        // vary: the broker/mingo send `{success: true, access_cert}`, sandmill
        // sends bare `{access_cert}` (and `{error}` on failure) — don't demand
        // a `success` field that isn't part of the contract.
        let cert_jws = value["access_cert"].as_str();
        if !status.is_success() || cert_jws.is_none() {
            let reason = value["reason"]
                .as_str()
                .or_else(|| value["error"].as_str())
                .unwrap_or("no reason given")
                .to_string();
            return Err(AgentError::Idp { status: status.as_u16(), reason });
        }
        let cert = AccessCert::parse(cert_jws.expect("checked above"))?;
        self.access
            .insert(self.aud_key(audience), AccessSession { key: access_key, cert });
        Ok(())
    }

    async fn ensure_fresh_access(&mut self, audience: &str) -> Result<()> {
        let deadline = (Utc::now() + Duration::seconds(ACCESS_REFRESH_MARGIN_SECONDS)).timestamp();
        let stale = match self.access.get(&self.aud_key(Some(audience))) {
            None => true,
            Some(s) => s.cert.claims().exp <= deadline,
        };
        if stale {
            self.mint(Some(audience)).await?;
        }
        Ok(())
    }

    /// Like [`Self::assertion_for`], but also returns the access key's 32-byte
    /// seed, so the caller can sign an external payload (e.g. an SBO envelope)
    /// with the SAME key the access cert certifies — the envelope-key binding
    /// verifiers enforce (`signer key == access cert key`).
    pub async fn assertion_with_access_seed(&mut self, audience: &str) -> Result<(String, [u8; 32])> {
        let presentation = self.assertion_for(audience).await?;
        let seed = *self
            .access
            .get(&self.aud_key(Some(audience)))
            .expect("assertion_for minted an access session")
            .key
            .secret_bytes();
        Ok((presentation, seed))
    }

    /// Assemble an RP-facing `access_cert~assertion~warrant~config_cert` bundle
    /// for `audience`. Re-mints the access cert first if stale. Requires a held
    /// config-cert-signed warrant for `audience` ([`Self::add_grant`]).
    pub async fn assertion_for(&mut self, audience: &str) -> Result<String> {
        self.ensure_fresh_access(audience).await?;
        let (warrant, config_cert) = self
            .grants
            .get(audience)
            .ok_or_else(|| AgentError::NoWarrant { audience: audience.to_string() })?
            .clone();
        let session = self
            .access
            .get(&self.aud_key(Some(audience)))
            .expect("ensure_fresh_access set it");
        let assertion = Assertion::create(
            audience,
            Duration::minutes(ASSERTION_VALIDITY_MINUTES),
            &session.key,
        )?;
        let presentation = AccessPresentation {
            access_cert: session.cert.clone(),
            assertion,
            warrant,
            config_cert,
        };
        Ok(presentation.encode())
    }
}

/// 8 random hex chars, for a generated nonce / suffix.
fn random_hex() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_host_extraction() {
        assert_eq!(url_host("https://mingo.place"), "mingo.place");
        assert_eq!(url_host("http://127.0.0.1:7899/"), "127.0.0.1:7899");
        assert_eq!(url_host("https://mingo.place/path"), "mingo.place");
    }
}
