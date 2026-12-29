//! Fallback fetcher for BrowserID discovery
//!
//! Tries DNS with DNSSEC first, falls back to broker if needed.

use browserid_core::{discovery::SupportDocument, DnssecStatus};

use browserid_dnssec::DnsFetcher;
use crate::error::VerifierError;
use crate::fetch::fetch_support_document;

/// Discovery result including the authoritative domain
#[derive(Clone)]
pub struct FallbackResult {
    /// The support document
    pub document: SupportDocument,
    /// The domain that is authoritative (email domain for primary, broker for fallback)
    pub authoritative_domain: String,
    /// Whether this is a primary IdP (via DNS) or fallback broker
    pub is_primary: bool,
    /// The DNSSEC record's `host=` value, when set: the domain's declared
    /// serving host for `.well-known` and every support-doc path (hosted
    /// primaries, bean g5qt). `None` = the domain serves its own surface.
    pub serving_host: Option<String>,
    /// Until when (UNIX time) the DNSSEC proofs behind this are valid: the
    /// earliest of them. `None`: not known, so it must not be kept.
    pub expires: Option<u64>,
}

/// What a domain says about itself.
#[derive(Clone)]
pub struct OwnRecord {
    /// Its own issuer, or `None` if it provably has none.
    pub found: Option<FallbackResult>,
    /// As [`FallbackResult::expires`].
    pub expires: Option<u64>,
}

/// Resolves the authoritative BrowserID support for an email domain.
///
/// Abstracted so the verifier can be exercised with a mock in tests without a
/// live DNS/HTTP round-trip. Production uses [`FallbackFetcher`].
pub trait Discoverer: Sync {
    /// Discover the authoritative support document for `domain`.
    fn discover(
        &self,
        domain: &str,
    ) -> impl std::future::Future<Output = Result<FallbackResult, VerifierError>> + Send;

    /// Whether `domain` has an issuer of its own, and which. Cheaper than
    /// [`Self::discover`] where that would go on to look the fallback up.
    fn discover_own(
        &self,
        domain: &str,
    ) -> impl std::future::Future<Output = Result<OwnRecord, VerifierError>> + Send {
        async move {
            let found = self.discover(domain).await?;
            let expires = found.expires;
            Ok(OwnRecord { found: found.is_primary.then_some(found), expires })
        }
    }
}

/// Fetcher that tries DNS first, falls back to broker
pub struct FallbackFetcher {
    dns_fetcher: DnsFetcher,
    trusted_broker: String,
    /// Dev only (auto-enabled for a localhost broker): when the broker's own
    /// domain has no DNSSEC, trust the key it serves at `.well-known/browserid`.
    /// Safe because it is scoped to localhost/127.* — never a real domain.
    dev_local_broker: bool,
}

fn is_local(domain: &str) -> bool {
    domain.starts_with("localhost") || domain.starts_with("127.")
}

impl FallbackFetcher {
    /// Create a new fallback fetcher
    pub fn new(trusted_broker: String) -> Result<Self, String> {
        Ok(Self {
            dns_fetcher: DnsFetcher::new()?,
            dev_local_broker: is_local(&trusted_broker),
            trusted_broker,
        })
    }

    /// Create with custom DNS fetcher (for testing)
    pub fn with_dns_fetcher(dns_fetcher: DnsFetcher, trusted_broker: String) -> Self {
        Self {
            dns_fetcher,
            dev_local_broker: is_local(&trusted_broker),
            trusted_broker,
        }
    }

    /// Discover BrowserID support for a domain.
    ///
    /// 1. Query DNS for _browserid.<domain> with DNSSEC.
    /// 2. If a DNSSEC-validated record is found: use as primary IdP, taking the
    ///    identity key from the DNSSEC record (never from `.well-known`).
    /// 3. If insecure/not found: fall back to the broker — whose key is ALSO
    ///    resolved via DNSSEC (the broker must publish an authenticated record).
    /// 4. If BOGUS: reject (DNSSEC validation failure).
    ///
    /// `.well-known` is fetched only for endpoint discovery (auth/provision
    /// paths); the trusted key is always the DNSSEC-validated one. There is no
    /// path by which a key served solely via `.well-known` is trusted.
    pub async fn discover(&self, domain: &str) -> Result<FallbackResult, VerifierError> {
        if self.dev_local_broker && domain == self.trusted_broker {
            return self.fallback_to_broker().await;
        }
        let own = self.discover_own(domain).await?;
        match own.found {
            Some(found) => Ok(found),
            None => {
                let mut found = self.fallback_to_broker().await?;
                // Good while both the denial and the broker's record are.
                found.expires = found.expires.zip(own.expires).map(|(a, b)| a.min(b));
                Ok(found)
            }
        }
    }

    /// `domain`'s own record, without asking about the broker.
    pub async fn discover_own(&self, domain: &str) -> Result<OwnRecord, VerifierError> {
        let dns_result = self.dns_fetcher.lookup(domain).await;
        let expires = dns_result.expires;
        let found = match dns_result.dnssec_status {
            DnssecStatus::Secure => match dns_result.record {
                Some(record) => {
                    // Primary IdP: identity key comes from the DNSSEC record.
                    let serving_host = record.host.clone();
                    let document = resolve_with_dnssec_key(domain, record).await?;
                    Some(FallbackResult { document, authoritative_domain: domain.to_string(), is_primary: true, serving_host, expires })
                }
                // DNSSEC-validated NXDOMAIN.
                None => None,
            },
            DnssecStatus::Insecure => None,
            // DNSSEC validation failed - reject
            DnssecStatus::Bogus => return Err(VerifierError::DnssecValidationFailed { domain: domain.to_string() }),
        };
        Ok(OwnRecord { found, expires })
    }

    /// Fall back to the trusted broker. The broker's identity key is resolved
    /// via DNSSEC too — the broker MUST publish an authenticated `_browserid`
    /// record (browserid.me does). A broker without a DNSSEC-validated record
    /// is a hard error, never a well-known downgrade.
    async fn fallback_to_broker(&self) -> Result<FallbackResult, VerifierError> {
        let broker = self.trusted_broker.clone();
        if self.dev_local_broker {
            // DEV (localhost): a loopback broker has no DNSSEC record to look
            // up, and since a DoT transport failure is a hard reject (D14) an
            // offline dev box must not depend on reaching the resolver at all.
            // Trust the key the local broker serves at `.well-known/browserid`.
            // Scoped to localhost/127.*, never a real domain.
            let doc = document(&broker, None, true).await?;
            let keys = browserid_core::IssuerKeys::new(doc.keys.clone()).map_err(|e| {
                VerifierError::Discovery(format!("local dev broker '{broker}' serves no usable key: {e}"))
            })?;
            let doc = doc.with_discovered_keys(keys);
            return Ok(FallbackResult {
                document: doc,
                authoritative_domain: broker,
                is_primary: false,
                serving_host: None,
                expires: None,
            });
        }
        let dns_result = self.dns_fetcher.lookup(&broker).await;
        let expires = dns_result.expires;

        match dns_result.dnssec_status {
            DnssecStatus::Secure => match dns_result.record {
                Some(record) => {
                    let serving_host = record.host.clone();
                    let doc = resolve_with_dnssec_key(&broker, record).await?;
                    Ok(FallbackResult {
                        document: doc,
                        authoritative_domain: broker,
                        is_primary: false,
                        serving_host,
                        expires,
                    })
                }
                None => Err(VerifierError::Discovery(format!(
                    "trusted broker '{}' publishes no DNSSEC _browserid record",
                    broker
                ))),
            },
            DnssecStatus::Insecure => Err(VerifierError::Discovery(format!(
                "trusted broker '{}' discovery is not DNSSEC-authenticated",
                broker
            ))),
            DnssecStatus::Bogus => Err(VerifierError::DnssecValidationFailed { domain: broker }),
        }
    }
}

/// `allow_http`: dev only, for a localhost broker with no TLS or DNSSEC.
async fn document(host: &str, issuer: Option<&str>, allow_http: bool) -> Result<SupportDocument, VerifierError> {
    fetch_support_document(host, issuer, allow_http).await.map_err(|e| VerifierError::Discovery(format!("support document of {host}: {e}")))
}

/// Fetch `.well-known/browserid` from the record's host and keep the keys
/// the authenticated record vouches for (§3.2 step 5). No key kept is an
/// error: trust is rooted in the record, never in what the host serves.
async fn resolve_with_dnssec_key(
    domain: &str,
    record: browserid_core::DnsRecord,
) -> Result<SupportDocument, VerifierError> {
    let host = record.well_known_host(domain);
    // A `host=` may serve many issuers: say which one this fetch is for.
    let issuer = record.host.as_ref().map(|_| domain);
    let doc = document(host, issuer, false).await?;
    let keys = browserid_dnssec::issuer_keys(&record, &doc.keys).map_err(|e| {
        VerifierError::Discovery(format!("{host} serves no key that {domain}'s _browserid record vouches for: {e}"))
    })?;
    Ok(doc.with_discovered_keys(keys))
}

impl Discoverer for FallbackFetcher {
    fn discover(
        &self,
        domain: &str,
    ) -> impl std::future::Future<Output = Result<FallbackResult, VerifierError>> + Send {
        FallbackFetcher::discover(self, domain)
    }
    fn discover_own(
        &self,
        domain: &str,
    ) -> impl std::future::Future<Output = Result<OwnRecord, VerifierError>> + Send {
        FallbackFetcher::discover_own(self, domain)
    }
}
