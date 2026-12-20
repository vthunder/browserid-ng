//! A service with an address of its own at a hosted domain.
//!
//! A service is a program, not a person: nobody signs in as it and nobody
//! approves it at a broker. Its domain's admin registers its public key with
//! the domain's hosted provider, once. From then on the service fetches its
//! own certificates by proving that key, renews them the same way, and signs
//! its own grants: it acts as itself, for nobody else.
//!
//! ```no_run
//! # async fn demo() -> Result<(), browserid_agent::AgentError> {
//! use browserid_agent::service::{self, ServiceKeys};
//!
//! let keys = ServiceKeys::generate();
//! println!("register this key for paymaster@example.org: {}", keys.public()?);
//! // ... once the admin has pasted it into the provider's Domains page:
//! let certs = service::fetch_certs("https://idp.browserid.me", "paymaster@example.org", &keys).await?;
//! let mut agent = service::agent("paymaster@example.org", &keys, &certs)?;
//! agent.add_self_grant(&keys, &certs, "https://record.example.org", &["record:write"])?;
//! let presentation = agent.assertion_for("https://record.example.org").await?;
//! # Ok(()) }
//! ```

use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};

use browserid_core::device::{Binding, DeviceCert, HolderMatcher, Purpose, ScopeEntry, Warrant};
use browserid_core::{Assertion, KeyPair};

use crate::{no_proxy_client, stored_key, AgentError, DeviceAgent, DeviceCredential, Result};

/// The path, at the provider, a service asks for its certificates.
pub const SERVICE_CERT_PATH: &str = "/idp/service_cert";

/// A service's two keys, in their stored form (`mldsa44:<base64url seed>`):
/// secrets, both. The first proves the service to its provider and signs its
/// access requests; the second signs its own grants.
#[derive(Clone, Serialize, Deserialize)]
pub struct ServiceKeys {
    pub device_key: String,
    pub config_key: String,
}

impl std::fmt::Debug for ServiceKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ServiceKeys(<redacted>)")
    }
}

impl ServiceKeys {
    #[must_use]
    pub fn generate() -> Self {
        Self { device_key: stored_key(&KeyPair::generate()), config_key: stored_key(&KeyPair::generate()) }
    }

    fn pair(&self) -> Result<(KeyPair, KeyPair)> {
        Ok((crate::parse_stored_key(&self.device_key)?, crate::parse_stored_key(&self.config_key)?))
    }

    /// What the domain's admin registers: the two public keys, joined by `~`.
    /// Not a secret. A service whose grants name a certain holder appends it
    /// (`~svc.name`); otherwise the provider gives it `svc.<its name>`.
    pub fn public(&self) -> Result<String> {
        let (device, config) = self.pair()?;
        Ok(format!("{}~{}", device.public_key().to_typed(), config.public_key().to_typed()))
    }
}

/// What the provider answers a registered service.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServiceCerts {
    /// The certificate over the first key: it mints access certificates.
    pub device_cert: String,
    /// The certificate over the second key: it signs the service's grants.
    pub config_cert: String,
    /// Where access certificates are minted.
    pub access_mint: String,
}

impl ServiceCerts {
    /// When the earlier of the two runs out (UNIX seconds). Fetch again
    /// before then: nothing but the registered key is needed.
    pub fn expires_at(&self) -> Result<i64> {
        let exp = |c: &str| DeviceCert::parse(c).map(|c| c.claims().exp).map_err(|e| AgentError::InvalidCredential(e.to_string()));
        Ok(exp(&self.device_cert)?.min(exp(&self.config_cert)?))
    }
}

/// Whether an error from [`fetch_certs`] says the key is not registered (or
/// the entry is disabled): the provider says no more than that.
#[must_use]
pub fn is_not_registered(e: &AgentError) -> bool {
    matches!(e, AgentError::Idp { status: 403, reason } if reason == "not_registered")
}

/// Asks `provider` (its origin, e.g. `https://idp.browserid.me`) for the
/// certificates of `identity`, proving the registered key. The same call
/// renews.
///
/// # Errors
///
/// [`AgentError::Idp`] with `not_registered` ([`is_not_registered`]) until the
/// domain's admin has registered [`ServiceKeys::public`] for `identity`, and
/// again once the entry is disabled or its key replaced.
pub async fn fetch_certs(provider: &str, identity: &str, keys: &ServiceKeys) -> Result<ServiceCerts> {
    let (device, config) = keys.pair()?;
    let provider = provider.trim_end_matches('/');
    let url = format!("{provider}{SERVICE_CERT_PATH}");
    let assertion = Assertion::create(&url, Duration::minutes(2), &device)?;
    let response = no_proxy_client()
        .post(&url)
        .json(&serde_json::json!({ "identity": identity, "assertion": assertion.encoded() }))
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
    let bad = |m: String| AgentError::InvalidCredential(m);
    let field = |k: &str| value[k].as_str().map(str::to_string).ok_or_else(|| bad(format!("the provider's answer has no {k}: is the second key registered?")));
    let certs = ServiceCerts { device_cert: field("device_cert")?, config_cert: field("config_cert")?, access_mint: field("access_cert")? };
    // What came back is for these keys and this identity, or it is not used.
    let check = |cert: &str, key: &KeyPair, purpose: Purpose| -> Result<()> {
        let cert = DeviceCert::parse(cert).map_err(|e| bad(e.to_string()))?;
        if cert.public_key() != &key.public_key() || cert.purpose() != purpose || !cert.authorizes_identity(identity) {
            return Err(bad(format!("the provider answered a certificate that is not {identity}'s over this key")));
        }
        Ok(())
    };
    check(&certs.device_cert, &device, Purpose::Authentication)?;
    check(&certs.config_cert, &config, Purpose::Authorization)?;
    Ok(certs)
}

/// The agent that presents as `identity` with these certificates. It holds no
/// grant yet: [`DeviceAgent::add_self_grant`] for each audience.
pub fn agent(identity: &str, keys: &ServiceKeys, certs: &ServiceCerts) -> Result<DeviceAgent> {
    let domain = identity.rsplit_once('@').map(|(_, d)| d).ok_or_else(|| AgentError::InvalidCredential(format!("{identity} is not an address")))?;
    DeviceAgent::new(DeviceCredential {
        device_key: keys.device_key.clone(),
        agent_device_cert: certs.device_cert.clone(),
        // The issuer is the identity's own domain; the provider only hosts it.
        idp: format!("https://{domain}"),
        access_mint: Some(certs.access_mint.clone()),
        identity: Some(identity.to_string()),
    })
}

impl DeviceAgent {
    /// Hold a grant from this identity to itself for `audience`: what it
    /// presents when it acts for nobody else. Signed here with the service's
    /// second key, bound to its holder, and good for as long as the
    /// certificate over that key, whose status it shares: revoking the
    /// certificate revokes the grant.
    pub fn add_self_grant(&mut self, keys: &ServiceKeys, certs: &ServiceCerts, audience: &str, scopes: &[&str]) -> Result<String> {
        let (_, config) = keys.pair()?;
        let bad = |m: String| AgentError::InvalidWarrant(m);
        let cert = DeviceCert::parse(&certs.config_cert).map_err(|e| bad(format!("config cert: {e}")))?;
        let status = cert.claims().status.clone().ok_or_else(|| bad("the config cert has no status to share".into()))?;
        let left = cert.claims().exp - Utc::now().timestamp();
        if left <= 0 {
            return Err(bad("the config cert has run out: fetch the certificates again".into()));
        }
        let me = self.email().to_string();
        let warrant = Warrant::create_v2(
            &me,
            &me,
            Binding::Holder { matcher: HolderMatcher::new(self.holder.as_str()).map_err(|e| bad(e.to_string()))? },
            audience,
            scopes.iter().map(|s| ScopeEntry::from((*s).to_string())).collect(),
            Duration::seconds(left),
            &config,
            status,
        )
        .map_err(|e| bad(e.to_string()))?;
        self.add_grant(warrant.encoded(), &certs.config_cert)
    }
}
