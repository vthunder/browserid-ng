//! Domain discovery for BrowserID-NG
//!
//! A domain's identity key is discovered from its authenticated `_browserid`
//! DNSSEC record — the sole root of trust (browserid-ng-28uc). The
//! `/.well-known/browserid` support document is still fetched, but only for
//! endpoint discovery (authentication/provisioning paths); it is never a source
//! of trusted keys. This module models the support-document shape and parsing;
//! DNSSEC lookup + key resolution live in the broker's DNS/fallback fetchers.

use serde::{Deserialize, Serialize};

use crate::{IssuerKeys, PublicKey, Result};

/// A domain's BrowserID support document
///
/// Published at `https://<domain>/.well-known/browserid`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SupportDocument {
    /// The issuer's keys as RESOLVED: the served `keys` whose hashes are in
    /// the authenticated `_browserid` record. Set only by a resolver, in
    /// process. It is never read from or written to the wire, so a fetched
    /// document cannot carry it.
    #[serde(skip)]
    pub issuer_keys: Option<IssuerKeys>,

    /// The issuer's typed keys (protocol v2 §3.1). Untrusted until matched
    /// against the authenticated `_browserid` record.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<PublicKey>,

    /// The current key statement (protocol v2 §3.5), if any.
    #[serde(rename = "key-statement", default, skip_serializing_if = "Option::is_none")]
    pub key_statement: Option<String>,

    /// Email address for attester notices.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact: Option<String>,

    /// Path to the authentication page
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authentication: Option<String>,

    /// Path to the provisioning page
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provisioning: Option<String>,

    /// Delegation to another domain
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority: Option<String>,

    // --- Device-cert conformance (docs/design/browserid-end-to-end-flow.md) ---
    /// Path to the batch device-cert issuance API (session/interactive-authed):
    /// issues the user (authentication) + config (authorization) device certs.
    #[serde(rename = "device-cert", skip_serializing_if = "Option::is_none")]
    pub device_cert: Option<String>,

    /// Path to the headless access-cert mint API (the device cert is the
    /// credential — this is what lets agents mint with no browser).
    #[serde(rename = "access-cert", skip_serializing_if = "Option::is_none")]
    pub access_cert: Option<String>,

    /// Path to the browser-facing device-authorization page. The login dialog
    /// opens it in a popup with `#email=…&device_pubkey=…&config_pubkey=…&
    /// return_origin=…`; the page authenticates the user first-party, calls the
    /// domain's own device-cert API for those pubkeys, and posts
    /// `{type:'browserid:device_certs', device_cert, config_cert}` back to
    /// `window.opener` (targetOrigin = return_origin), then closes.
    #[serde(rename = "device-authorization", skip_serializing_if = "Option::is_none")]
    pub device_authorization: Option<String>,

    /// Path to the device-authorization page's AGENT mode (merged
    /// provisioning): the broker's approval page opens it with
    /// `#agent_email=…&agent_pubkey=…&holder=…` to have this IdP sign a
    /// NAMED-agent device cert (an identity differing from the session's, e.g.
    /// a `+tag` sub-address). Absent = named agents unsupported here; as-you
    /// agents need no support (they are indistinguishable from devices).
    #[serde(rename = "agent-device-authorization", skip_serializing_if = "Option::is_none")]
    pub agent_device_authorization: Option<String>,

    /// Path to the browser-facing device-REVOCATION page. A registrar's
    /// account UI opens it with `#identity=…&return_origin=…` (optionally
    /// `&device_pubkey=…` for per-cert-capable IdPs) so the USER — never the
    /// registrar on its own authority — can revoke certs this IdP issued:
    /// the page authenticates the user first-party, confirms, flips the bit
    /// on this IdP's own status list, and posts
    /// `{type:'browserid:device_revoked', identity}` back to
    /// `window.opener` (targetOrigin = return_origin). Absent = this IdP
    /// offers no remote-initiated revocation (its certs run to expiry).
    #[serde(rename = "device-revoke", skip_serializing_if = "Option::is_none")]
    pub device_revocation: Option<String>,

    /// The http(s) `return_origin` values this issuer's ceremony page will
    /// deliver certs to (fallback-idp-api-v1 §3.1). Advisory: lets a web
    /// wallet fail before the user signs in. Loopback and custom-scheme
    /// origins are always accepted and are never listed here.
    #[serde(rename = "wallet-origins", skip_serializing_if = "Option::is_none")]
    pub wallet_origins: Option<Vec<String>>,

    /// Path to the admission-record request API (spec §7.5): connection
    /// grant requests + grant-authoring ceremonies. Its presence is the
    /// support advertisement resources capability-detect before attempting
    /// the credential-less connection lane; absent = unsupported here.
    #[serde(rename = "record-grants", skip_serializing_if = "Option::is_none")]
    pub record_grants: Option<String>,

    /// The registry role's discovery object (registry-api-v1 §5.5). Present
    /// only when this origin serves the registry API; clients MUST treat its
    /// absence as "no registry here". Like every other key, it carries no key
    /// material — trust roots stay in DNSSEC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<RegistrySupport>,
}

/// The `registry` object of a support document (registry-api-v1 §5.5).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RegistrySupport {
    /// Highest registry API version served (registry-api-v1 §5.1: an integer).
    pub version: u32,
    /// Absolute URL prefix of the API (registry-api-v1 §5.1: `…/api/v1`,
    /// no trailing slash). MUST be same-origin with the document advertising
    /// it — consumers reject an off-origin value. Its origin is the public
    /// origin request proofs build `htu` on.
    pub endpoint: String,
    /// This registry's signed status list (core §6.3), same-origin like
    /// `endpoint`. Advertisement only — verifiers reach lists through
    /// the `uri` inside each status ref.
    pub status_list: String,
    /// Browser-ceremony URLs a native wallet opens for flows it cannot
    /// perform natively; keys are defined by the fallback-IdP spec. REQUIRED
    /// on the wire (may be empty).
    #[serde(default)]
    pub browser: std::collections::BTreeMap<String, String>,
    /// The §4.2 login methods this registry offers (v1: `login_page`,
    /// `stored_key`). REQUIRED on the wire.
    #[serde(default)]
    pub login_methods: Vec<String>,
}

impl SupportDocument {
    /// Create a new support document. The keys it serves (`keys`) are
    /// untrusted: the authenticated `_browserid` record is the sole root of
    /// trust, and a key counts only when its hash is there (spec §3.2, bean
    /// zexp). The resolved set lives in `issuer_keys`, which never touches
    /// the wire ([`SupportDocument::with_discovered_keys`]).
    pub fn new() -> Self {
        Self {
            issuer_keys: None,
            keys: Vec::new(),
            key_statement: None,
            contact: None,
            authentication: None,
            provisioning: None,
            authority: None,
            device_cert: None,
            access_cert: None,
            device_authorization: None,
            agent_device_authorization: None,
            device_revocation: None,
            wallet_origins: None,
            record_grants: None,
            registry: None,
        }
    }

    /// Attach the resolved issuer keys to an in-process discovery RESULT.
    /// Resolver/test use only.
    pub fn with_discovered_keys(mut self, keys: IssuerKeys) -> Self {
        self.issuer_keys = Some(keys);
        self
    }

    /// [`Self::with_discovered_keys`] for a single key.
    pub fn with_discovered_key(self, public_key: PublicKey) -> Self {
        self.with_discovered_keys(public_key.into())
    }

    /// Set the keys this issuer serves.
    pub fn with_keys(mut self, keys: Vec<PublicKey>) -> Self {
        self.keys = keys;
        self
    }

    /// Set the key statement.
    pub fn with_key_statement(mut self, statement: impl Into<String>) -> Self {
        self.key_statement = Some(statement.into());
        self
    }

    /// Set the contact address for attester notices.
    pub fn with_contact(mut self, contact: impl Into<String>) -> Self {
        self.contact = Some(contact.into());
        self
    }

    /// Set the authentication path
    pub fn with_authentication(mut self, path: impl Into<String>) -> Self {
        self.authentication = Some(path.into());
        self
    }

    /// Set the provisioning path
    pub fn with_provisioning(mut self, path: impl Into<String>) -> Self {
        self.provisioning = Some(path.into());
        self
    }

    /// Set the device-cert issuance API path
    pub fn with_device_cert(mut self, path: impl Into<String>) -> Self {
        self.device_cert = Some(path.into());
        self
    }

    /// Set the headless access-cert mint API path
    pub fn with_access_cert(mut self, path: impl Into<String>) -> Self {
        self.access_cert = Some(path.into());
        self
    }

    /// Advertise the accepted http(s) wallet return origins (§3.1).
    pub fn with_wallet_origins(mut self, origins: Vec<String>) -> Self {
        self.wallet_origins = Some(origins);
        self
    }

    /// Set the browser-facing device-authorization page path
    pub fn with_device_authorization(mut self, path: impl Into<String>) -> Self {
        self.device_authorization = Some(path.into());
        self
    }

    pub fn with_agent_device_authorization(mut self, path: impl Into<String>) -> Self {
        self.agent_device_authorization = Some(path.into());
        self
    }

    /// Set the browser-facing device-revocation page path
    pub fn with_device_revocation(mut self, path: impl Into<String>) -> Self {
        self.device_revocation = Some(path.into());
        self
    }

    /// Set the admission-record request API path (spec §7.5) — the support
    /// advertisement for connection grant requests / authoring ceremonies.
    pub fn with_record_grants(mut self, path: impl Into<String>) -> Self {
        self.record_grants = Some(path.into());
        self
    }

    /// Set the registry discovery object (registry-api-v1 §5.5)
    pub fn with_registry(mut self, registry: RegistrySupport) -> Self {
        self.registry = Some(registry);
        self
    }

    /// Create a delegation document
    pub fn delegate(authority: impl Into<String>) -> Self {
        Self {
            issuer_keys: None,
            keys: Vec::new(),
            key_statement: None,
            contact: None,
            authentication: None,
            provisioning: None,
            authority: Some(authority.into()),
            device_cert: None,
            access_cert: None,
            device_authorization: None,
            agent_device_authorization: None,
            device_revocation: None,
            wallet_origins: None,
            record_grants: None,
            registry: None,
        }
    }

    /// Check if this is a delegation
    pub fn is_delegation(&self) -> bool {
        self.authority.is_some()
    }
}

/// Configuration for domain discovery
#[derive(Debug, Clone)]
pub struct DiscoveryConfig {
    /// Maximum number of delegation hops to follow
    pub max_delegation_depth: usize,

    /// Whether to require HTTPS
    pub require_https: bool,

    /// Fallback broker domain for domains without native support
    pub fallback_broker: Option<String>,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            max_delegation_depth: 5,
            require_https: true,
            fallback_broker: None,
        }
    }
}

/// Trait for fetching support documents
///
/// This allows different implementations:
/// - HTTP fetcher (production)
/// - Mock fetcher (testing)
/// - DNSSEC-verified fetcher (future)
pub trait SupportDocumentFetcher {
    /// Fetch the support document for a domain
    fn fetch(&self, domain: &str) -> Result<SupportDocument>;
}

/// Result of domain discovery
#[derive(Debug, Clone)]
pub struct DiscoveryResult {
    /// The resolved domain (after following delegations)
    pub domain: String,

    /// The support document
    pub document: SupportDocument,

    /// The delegation chain followed (if any)
    pub delegation_chain: Vec<String>,
}

/// Discover BrowserID support for a domain
pub fn discover<F: SupportDocumentFetcher>(
    domain: &str,
    fetcher: &F,
    config: &DiscoveryConfig,
) -> Result<DiscoveryResult> {
    let mut current_domain = domain.to_string();
    let mut delegation_chain = Vec::new();
    let mut visited = std::collections::HashSet::new();

    for _ in 0..config.max_delegation_depth {
        let doc = fetcher.fetch(&current_domain)?;

        if let Some(ref authority) = doc.authority {
            // Check for self-delegation
            if authority == &current_domain {
                return Err(crate::Error::DiscoveryFailed {
                    domain: domain.to_string(),
                    reason: format!(
                        "Circular reference in delegating authority: {} > {}",
                        current_domain, authority
                    ),
                });
            }

            // Check for circular reference
            if visited.contains(authority) || authority == domain {
                let chain_str = delegation_chain.join(" > ");
                return Err(crate::Error::DiscoveryFailed {
                    domain: domain.to_string(),
                    reason: format!(
                        "Circular reference in delegating authority: {} > {}",
                        chain_str, authority
                    ),
                });
            }

            // Follow delegation
            visited.insert(current_domain.clone());
            delegation_chain.push(current_domain.clone());
            current_domain = authority.clone();
        } else {
            // Found final document
            return Ok(DiscoveryResult {
                domain: current_domain,
                document: doc,
                delegation_chain,
            });
        }
    }

    // Build the chain string for the error message
    let mut chain_parts = delegation_chain.clone();
    chain_parts.push(current_domain);
    let chain_str = chain_parts.join(" > ");

    Err(crate::Error::DiscoveryFailed {
        domain: domain.to_string(),
        reason: format!("Too many hops while delegating authority: {}", chain_str),
    })
}

/// Extract domain from email address (canonical strict parse, audit L1).
pub fn domain_from_email(email: &str) -> Option<&str> {
    crate::identity::email_domain(email)
}

/// Build the well-known URL for a domain
pub fn well_known_url(domain: &str, https: bool) -> String {
    let scheme = if https { "https" } else { "http" };
    format!("{}://{}/.well-known/browserid", scheme, domain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KeyPair;
    use std::collections::HashMap;

    struct MockFetcher {
        documents: HashMap<String, SupportDocument>,
    }

    impl SupportDocumentFetcher for MockFetcher {
        fn fetch(&self, domain: &str) -> Result<SupportDocument> {
            self.documents.get(domain).cloned().ok_or_else(|| {
                crate::Error::DiscoveryFailed {
                    domain: domain.to_string(),
                    reason: "not found".into(),
                }
            })
        }
    }

    #[test]
    fn test_discover_direct() {
        let key = KeyPair::generate();
        let mut fetcher = MockFetcher {
            documents: HashMap::new(),
        };
        fetcher.documents.insert(
            "example.com".to_string(),
            SupportDocument::new().with_discovered_key(key.public_key())
                .with_authentication("/auth")
                .with_provisioning("/provision"),
        );

        let config = DiscoveryConfig::default();
        let result = discover("example.com", &fetcher, &config).unwrap();

        assert_eq!(result.domain, "example.com");
        assert!(result.delegation_chain.is_empty());
        assert_eq!(result.document.authentication, Some("/auth".to_string()));
    }

    #[test]
    fn test_discover_with_delegation() {
        let key = KeyPair::generate();
        let mut fetcher = MockFetcher {
            documents: HashMap::new(),
        };

        // example.com delegates to idp.example.net
        fetcher
            .documents
            .insert("example.com".to_string(), SupportDocument::delegate("idp.example.net"));

        fetcher.documents.insert(
            "idp.example.net".to_string(),
            SupportDocument::new().with_discovered_key(key.public_key()),
        );

        let config = DiscoveryConfig::default();
        let result = discover("example.com", &fetcher, &config).unwrap();

        assert_eq!(result.domain, "idp.example.net");
        assert_eq!(result.delegation_chain, vec!["example.com"]);
    }

    #[test]
    fn test_domain_from_email() {
        assert_eq!(domain_from_email("alice@example.com"), Some("example.com"));
        assert_eq!(domain_from_email("bob@sub.example.org"), Some("sub.example.org"));
        assert_eq!(domain_from_email("invalid"), None);
    }

    #[test]
    fn test_support_document_serialization() {
        let key = KeyPair::generate();
        let doc = SupportDocument::new().with_discovered_key(key.public_key())
            .with_authentication("/browserid/auth")
            .with_provisioning("/browserid/provision");

        let json = serde_json::to_string_pretty(&doc).unwrap();
        println!("{}", json);

        let parsed: SupportDocument = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.authentication, Some("/browserid/auth".to_string()));
    }
}
