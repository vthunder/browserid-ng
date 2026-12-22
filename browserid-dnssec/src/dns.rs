//! Issuer discovery (protocol v2 §3.2) and the MX lookup.
//!
//! [`DnsFetcher::lookup`] answers "is this domain an issuer, and with which
//! key hashes?". The answer comes from a DNSSEC chain validated locally:
//! the real chain when every link meets the bar, the attester's otherwise.
//! A resolver's AD flag is never relied on for it.
//!
//! - A validated record → `Secure` with the record.
//! - A validated denial → `Secure` with no record: the domain has no issuer
//!   and the fallback path applies.
//! - Anything else — no answer, an answer that does not validate, an
//!   expired one — → `Bogus`: a hard reject. An attacker who can block the
//!   attester must not be able to demote a domain to the fallback path
//!   (audit 2026-11 D14).
//!
//! [`DnsFetcher::lookup_mx`] is separate and unchanged: it asks a validating
//! resolver over DNS-over-TLS and decides nothing about trust.

use browserid_core::DnsLookupResult;
use crate::proof::TrustConfig;
use crate::resolver::{ProofSource, Resolver, TcpProofSource};
use futures_util::StreamExt;
use hickory_client::client::Client;
use hickory_client::proto::runtime::TokioRuntimeProvider;
use hickory_client::proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_client::proto::rr::{DNSClass, Name, RData, RecordType};
use hickory_client::proto::rustls::tls_client_connect;
use hickory_client::proto::xfer::DnsHandle;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// Default DNS-over-TLS resolver address (Google Public DNS)
const DEFAULT_RESOLVER: &str = "8.8.8.8:853";

/// TLS server name for the default resolver's certificate
const DEFAULT_TLS_NAME: &str = "dns.google";

/// Default DNS-over-TLS port
const DEFAULT_DOT_PORT: u16 = 853;

/// Budget within which a failed DoT exchange is retried once (audit
/// 2026-11 Q2 (b): "retry once with a short budget, then hard reject").
/// The retry is attempted only while this much time has not yet elapsed
/// since the first attempt began; each attempt is still bounded by the
/// client's own query timeout.
pub const TRANSPORT_RETRY_BUDGET: Duration = Duration::from_secs(2);

/// Env switch for deterministic test runs: every `_browserid` lookup answers
/// as an authenticated NXDOMAIN (so discovery takes the fallback path)
/// without touching the network. Test suites and the release-candidate
/// pipeline set it so a public resolver's hiccup can never decide a run.
/// The name is deliberately alarming: it disables DNSSEC discovery. The
/// broker refuses to start with it set on a non-local domain.
pub const OFFLINE_DNS_ENV: &str = "BROWSERID_INSECURE_OFFLINE_DNS_FOR_TESTS";

/// Whether [`OFFLINE_DNS_ENV`] is set to `1` (read once per process).
pub fn offline_for_tests() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        let on = std::env::var(OFFLINE_DNS_ENV).map(|v| v == "1").unwrap_or(false);
        if on {
            tracing::warn!("{OFFLINE_DNS_ENV}=1: DNSSEC discovery is OFF, every domain reads as having no _browserid record (tests only)");
        }
        on
    })
}

/// Shared rustls config with WebPKI roots, built once
fn tls_client_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let root_store = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            Arc::new(
                rustls::ClientConfig::builder()
                    .with_root_certificates(root_store)
                    .with_no_client_auth(),
            )
        })
        .clone()
}

/// Environment variable: the attester's DNS address, `host:port`. Overrides
/// [`REFERENCE_ATTESTER_ADDR`].
pub const ATTESTER_ADDR_ENV: &str = "BROWSERID_ATTESTER_ADDR";
/// Environment variable: the pinned attester keys, comma-separated typed
/// keys. Overrides [`REFERENCE_ATTESTER_KEY`]; set it empty to pin none.
pub const ATTESTER_KEYS_ENV: &str = "BROWSERID_ATTESTER_KEYS";
/// The reference attester's DNS address, plain DNS over TCP (protocol spec,
/// Appendix B).
pub const REFERENCE_ATTESTER_ADDR: &str = "attester.browserid.me:5300";
/// The reference attester's key (protocol spec, Appendix B). DNSKEY tag
/// 63056, DS SHA-256 digest `3ca33a0a6e93a810f59d54cdc5636f60ba16147734d06fb140cfb70c9a3489e7`.
pub const REFERENCE_ATTESTER_KEY: &str = "mldsa44:BOPO1VGvJZlZJ6g1JICWB-FVRTHN6fZfvu2D3nDcIRE0JD2ZbpHGaOzARkiIPfB8ojZVZXqg8XvInn0zEUSxKl1u4RZVblBOlXRasrBD8Jp_1aBmh2E4uNjH1343liKcRh6d4Uz1lFSBDzKohLmVriV2WWkSutx09v5BIlk6NyVyz3GLt18f-p3UkA_97J06X-YhV1drCR0MwkFiXqNAN1ugV_m5JBKcMjQpFHXupoUIT7s3BcaMQ5oZDn42WhNaN7GQayaZ2s9XcfCryGmck6Yd6TcCMQCnpTfv0KkIfzCZPncCnpk6orkBJ3zLj7L1ZoIasiFYaqJT0UIPP03INlw7r3gKmNsUf6Ugj_a5jk1NvheUXw5WsO7SHibxrc9pDZBE1AMa8bxhwssZNvZ79tWC-dO8nwu5uhs6fMy9XehGLyRvhjjuaBAlSv89B5UHM8_uwVIHdNKVR7_qehY4FvRpiAj0YOU64KEcdcfmHTvWRn17uAWQ4HKBC2Vwv83IBoYiNq-Ip0hivRAtuwkqjsy5KHLFuTz1-3YKpYVZp9i4lBd9WaXBchIxKLajqZAd_G24AbMQvMMygXCnhWMyNJQ-bgv7Z8j04EdwBBRHUhJdTwt2z7fGij8TxG3QdE60BTRtUNxjLmZI3NgenQHOYACV8IHjOD81Gn2CpUWb8sq2I-TLbEgcw51jc9a8XUj00c0bHzk_Y6ALm1WXCD1vD0I9eFZG9k8zdBIs2tETMEsgbsBuV-koI2U7O06vdhNBe-lJkkdz-B-FHH9NFAqlvum8fuJCodqHbArkhMARWw0wjqvRAz4tnH1wCmhhfKR0_V9pyIEAuguRhUoXUtBFUEqvOwuH6Yw8HtOde3WaLGqSvm8AGJyXB-5svbk9NP0zxVJo9Hk8F51BT_6VkzxirKpSBDDe5Z_0F-yfvTyvX9uihChqlcnmYt4af0GRJ16PYq9320T0bFZWv084fCCUQheRkbWyQ_gRzjYn8WBa07LvTWpAfn41pjDFFrQIFf_hpjsaMAmL9EbBWMWTwpyQiExsOkUsQ1zTg8OdSt8gSravVIloBauQUHPs-EVf7eHiPOfSRNLf6TZRr-QiROjIhJ89R3VSPeTvFbRrRQUFGI94RL-GkXE6B3DT_TbaXPVIoi6Y4u-0cRO9QGqplkOF8cJVudN5HccgVULmHiGyihfdWL9QIt3GOBRjj23TfF_GfhZoCWfm2Z4McPkbON848HcqrFHWdh7R6zAcdjSsHxFSzx4D2PcrVq6-dnP3CnKTbsJVBP114BXG_BON9tdXq7FaiaolwwhF5azqeh1SHNCwBa05a7_Tk_shqeGiFCXrDMJOntLfzrdfD1RSHaXfEW0kWsUamrofp1UV-y0Rm5nJP5X6vkIeoBJsxC7uTm8-g5JdS4Pp3nPXD1M5QoZgn_O3Bis3L7XPAXrX8WNYf7XguAAXcj85wPHd88KYLIZmW8AFcqHaM_qxTV1Ob0nVQY0Pd_-KOHI4FgBj_W-CUmxNzdRh8lAxQJpMNspivsR3sdRJ7U9XfnYPhcrO6TlzuOwzDu4MKmJUf1HqVT_DUFd3aiGAg86a7LLXfA-n4al5bz6BjsTlAWZXc2HYnjhlOLUeSItXTYwAq7sJZLFzOV53j5vuEsf-ZuYILTDptiWmcXisAil6qCAk7AtmB93ezF4V5PFEJ9goMHaGnGpCsexx9z_Q663W9sWXWgsBng2aZ2_PR5I-vi1VUQaOQF-PYw";

/// The attester address in use: [`ATTESTER_ADDR_ENV`], else the reference
/// attester.
pub fn attester_addr() -> String {
    std::env::var(ATTESTER_ADDR_ENV).unwrap_or_else(|_| REFERENCE_ATTESTER_ADDR.to_string())
}

/// The pinned attester keys in use, as a comma-separated list:
/// [`ATTESTER_KEYS_ENV`], else the reference attester's key.
pub fn attester_key_list() -> String {
    std::env::var(ATTESTER_KEYS_ENV).unwrap_or_else(|_| REFERENCE_ATTESTER_KEY.to_string())
}
/// Environment variable: the recursive resolver real DNSSEC chains are
/// fetched from, `ip:port` over TCP.
pub const RECURSIVE_ADDR_ENV: &str = "BROWSERID_DNS_RECURSIVE";
/// Default recursive resolver for real chains (Google Public DNS, TCP).
const DEFAULT_RECURSIVE: &str = "8.8.8.8:53";

/// Issuer discovery, and the MX lookup over DNS-over-TLS.
#[derive(Clone)]
pub struct DnsFetcher {
    resolver: Arc<Resolver>,
    resolver_addr: SocketAddr,
    tls_name: String,
    /// Only the default resolver ([`DnsFetcher::new`]) honours the offline
    /// test switch; one built for an explicit resolver is a test of the
    /// resolver itself and always talks to it.
    honor_offline_switch: bool,
}

impl DnsFetcher {
    /// Create a new DNS fetcher using Google Public DNS over TLS
    ///
    /// The attester is the reference attester (spec Appendix B) unless
    /// [`ATTESTER_ADDR_ENV`] and [`ATTESTER_KEYS_ENV`] say otherwise.
    pub fn new() -> Result<Self, String> {
        let mut f = Self::with_resolver(DEFAULT_RESOLVER, DEFAULT_TLS_NAME)?;
        f.honor_offline_switch = true;
        if offline_for_tests() {
            return Ok(f);
        }
        let trust = TrustConfig::from_key_list(&attester_key_list()).map_err(|e| e.to_string())?;
        let attester: Option<Arc<dyn ProofSource>> = Some(Arc::new(TcpProofSource::from_host(&attester_addr())?));
        let recursive = std::env::var(RECURSIVE_ADDR_ENV).unwrap_or_else(|_| DEFAULT_RECURSIVE.to_string());
        let real: Arc<dyn ProofSource> = Arc::new(TcpProofSource::from_host(&recursive)?);
        f.resolver = Arc::new(Resolver::new(trust, attester, Some(real)));
        Ok(f)
    }

    /// Replace how issuers are resolved (tests, or explicit configuration).
    pub fn with_issuer_resolver(mut self, resolver: Resolver) -> Self {
        self.resolver = Arc::new(resolver);
        self
    }

    /// The issuer resolver, for callers that need the proof itself.
    pub fn issuer_resolver(&self) -> &Resolver {
        &self.resolver
    }

    /// Create a DNS fetcher with a custom DNS-over-TLS resolver for MX
    /// lookups. It has no attester: issuer lookups are rejected until
    /// [`Self::with_issuer_resolver`] is called.
    ///
    /// `addr` is either an IP (port defaults to 853) or IP:port.
    /// `tls_name` is the hostname the resolver's TLS certificate must match
    /// (e.g., "dns.google" for 8.8.8.8, "cloudflare-dns.com" for 1.1.1.1).
    pub fn with_resolver(addr: &str, tls_name: &str) -> Result<Self, String> {
        let resolver_addr = if let Ok(socket_addr) = addr.parse::<SocketAddr>() {
            socket_addr
        } else if let Ok(ip) = addr.parse::<IpAddr>() {
            SocketAddr::new(ip, DEFAULT_DOT_PORT)
        } else {
            return Err(format!("Invalid resolver address: {}", addr));
        };

        if tls_name.is_empty() {
            return Err("TLS server name must not be empty".to_string());
        }

        Ok(Self {
            resolver: Arc::new(Resolver::new(TrustConfig::default(), None, None)),
            resolver_addr,
            tls_name: tls_name.to_string(),
            honor_offline_switch: false,
        })
    }

    /// Create a fresh client connection for a single query
    async fn connect(&self) -> Result<Client, String> {
        let (stream, sender) = tls_client_connect(
            self.resolver_addr,
            self.tls_name.clone(),
            tls_client_config(),
            TokioRuntimeProvider::new(),
        );

        let (client, bg) =
            Client::with_timeout(stream, sender, Duration::from_secs(5), None)
                .await
                .map_err(|e| format!("Failed to connect to DNS-over-TLS resolver: {}", e))?;

        // Spawn the background task - it will complete when the query is done
        tokio::spawn(bg);

        Ok(client)
    }

    /// Look up a domain's `_browserid` record (protocol v2 §3.2).
    ///
    /// - validated record -> `Secure` with the record: the domain is an issuer
    /// - validated denial -> `Secure` with no record: fall back to the broker
    /// - anything else -> `Bogus`: reject
    pub async fn lookup(&self, domain: &str) -> DnsLookupResult {
        if self.honor_offline_switch && offline_for_tests() {
            tracing::debug!("offline DNS (tests): _browserid.{} answers as an authenticated denial", domain);
            return DnsLookupResult::secure_nxdomain();
        }
        match self.resolver.resolve(domain).await {
            Ok(resolved) => match resolved.proven.record {
                Some(record) => DnsLookupResult::secure(record),
                None => DnsLookupResult::secure_nxdomain(),
            }
            .until(resolved.proven.expires),
            Err(e) => {
                tracing::warn!("issuer lookup for {} failed: {} - rejecting", domain, e);
                DnsLookupResult::bogus()
            }
        }
    }

    /// Does `domain` publish a usable MX record — and which host takes its
    /// mail? Step 3 of the claim-time authority hierarchy (browserid-ng-tsqk):
    /// a no-primary, no-handle domain may only take the SMTP verification
    /// loop if it actually accepts mail. The returned exchange host
    /// (preferred MX, lowercased, no trailing dot) additionally lets the
    /// broker recognize provider-hosted mail domains (e.g. Google Workspace's
    /// `aspmx.l.google.com`) and offer an OIDC proof of the same mailbox.
    ///
    /// `Ok(Some(host))`/`Ok(None)` are definitive answers; `Err` is a
    /// transport failure carrying no signal, and the caller decides how to
    /// degrade (the authority checker fails open). No DNSSEC requirement
    /// here — SMTP itself offers none, so demanding it of the routing
    /// decision would protect nothing.
    pub async fn lookup_mx(&self, domain: &str) -> Result<Option<String>, String> {
        let name = Name::from_str(&format!("{}.", domain))
            .map_err(|e| format!("invalid domain {domain}: {e}"))?;
        let client = self.connect().await?;

        let mut query = Query::new();
        query.set_name(name);
        query.set_query_type(RecordType::MX);
        query.set_query_class(DNSClass::IN);

        let mut message = Message::new();
        message.set_id(rand::random());
        message.set_message_type(MessageType::Query);
        message.set_op_code(OpCode::Query);
        message.set_recursion_desired(true);
        message.add_query(query);

        let mut response_stream = client.send(message);
        let response = match response_stream.next().await {
            Some(Ok(r)) => r,
            Some(Err(e)) => return Err(format!("MX lookup failed for {domain}: {e}")),
            None => return Err(format!("no MX response for {domain}")),
        };
        classify_mx_response(&response)
    }
}

/// Interpret an MX response into the preferred (lowest-preference) usable
/// exchange host. NXDomain and an empty answer are the definitive "does not
/// accept mail" (`None`); a null MX (`MX 0 .`, RFC 7505) is the domain
/// *saying* it accepts no mail and counts the same way. Anything that is not
/// a definitive answer is an error, never a silent `None` — refusing a claim
/// wants a real "no", not a resolver hiccup.
fn classify_mx_response(response: &Message) -> Result<Option<String>, String> {
    match response.response_code() {
        ResponseCode::NoError | ResponseCode::NXDomain => {}
        other => return Err(format!("MX query answered {other}")),
    }
    Ok(response
        .answers()
        .iter()
        .filter_map(|record| match record.data() {
            RData::MX(mx) if !mx.exchange().is_root() => Some(mx),
            _ => None,
        })
        .min_by_key(|mx| mx.preference())
        .map(|mx| {
            mx.exchange()
                .to_utf8()
                .trim_end_matches('.')
                .to_ascii_lowercase()
        }))
}

impl Default for DnsFetcher {
    fn default() -> Self {
        Self::new().expect("Failed to create DNS fetcher")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_client::proto::rr::Record;

    #[test]
    fn test_fetcher_creation() {
        let fetcher = DnsFetcher::new();
        assert!(fetcher.is_ok());
    }

    #[test]
    fn test_custom_resolver() {
        let fetcher = DnsFetcher::with_resolver("1.1.1.1:853", "cloudflare-dns.com");
        assert!(fetcher.is_ok());
    }

    #[test]
    fn test_custom_resolver_default_port() {
        let fetcher = DnsFetcher::with_resolver("1.1.1.1", "cloudflare-dns.com").unwrap();
        assert_eq!(fetcher.resolver_addr.port(), DEFAULT_DOT_PORT);
    }

    #[test]
    fn test_invalid_resolver() {
        let fetcher = DnsFetcher::with_resolver("not-an-address", "dns.example");
        assert!(fetcher.is_err());
    }

    #[test]
    fn test_empty_tls_name_rejected() {
        let fetcher = DnsFetcher::with_resolver("1.1.1.1", "");
        assert!(fetcher.is_err());
    }

    fn mx_response(code: ResponseCode, exchanges: &[&str]) -> Message {
        use hickory_client::proto::rr::rdata::MX;
        let mut message = Message::new();
        message.set_message_type(MessageType::Response);
        message.set_response_code(code);
        let name = Name::from_str("example.com.").unwrap();
        for (i, ex) in exchanges.iter().enumerate() {
            let rdata = RData::MX(MX::new(i as u16, Name::from_str(ex).unwrap()));
            message.add_answer(Record::from_rdata(name.clone(), 300, rdata));
        }
        message
    }

    #[test]
    fn mx_present_yields_the_preferred_exchange() {
        assert_eq!(
            classify_mx_response(&mx_response(ResponseCode::NoError, &["mx.example.com."])),
            Ok(Some("mx.example.com".to_string()))
        );
        // Lowest preference wins (mx_response assigns preference by index),
        // and the host comes back lowercased without the trailing dot.
        assert_eq!(
            classify_mx_response(&mx_response(
                ResponseCode::NoError,
                &["ASPMX.L.GOOGLE.COM.", "alt1.aspmx.l.google.com."]
            )),
            Ok(Some("aspmx.l.google.com".to_string()))
        );
    }

    #[test]
    fn mx_absent_and_nxdomain_are_definitively_false() {
        assert_eq!(classify_mx_response(&mx_response(ResponseCode::NoError, &[])), Ok(None));
        assert_eq!(classify_mx_response(&mx_response(ResponseCode::NXDomain, &[])), Ok(None));
    }

    /// RFC 7505: `MX 0 .` is the domain declaring it accepts no mail — that
    /// is a "no", not a usable exchange.
    #[test]
    fn null_mx_reads_as_no_mail() {
        assert_eq!(classify_mx_response(&mx_response(ResponseCode::NoError, &["."])), Ok(None));
        // …but a null MX alongside a real one does not mask it.
        assert_eq!(
            classify_mx_response(&mx_response(ResponseCode::NoError, &[".", "mx.example.com."])),
            Ok(Some("mx.example.com".to_string()))
        );
    }

    /// A resolver failure is not a definitive "no mail" — it must surface as
    /// an error so the authority checker can fail open instead of refusing
    /// legitimate claims during an outage.
    #[test]
    fn mx_servfail_is_an_error_not_a_no() {
        assert!(classify_mx_response(&mx_response(ResponseCode::ServFail, &[])).is_err());
        assert!(classify_mx_response(&mx_response(ResponseCode::Refused, &[])).is_err());
    }

}

#[cfg(test)]
mod live_tests {
    use super::*;

    /// Live DoT lookup against the default resolver — run with
    /// `cargo test -p browserid-dnssec -- --ignored` to validate the
    /// transport stack after dependency upgrades (audit L11: hickory 0.25 /
    /// rustls 0.23). The MX lookup is what still uses DNS-over-TLS.
    #[tokio::test]
    #[ignore]
    async fn live_dot_mx_lookup() {
        let fetcher = DnsFetcher::new().unwrap();
        let mx = fetcher.lookup_mx("gmail.com").await.expect("an answer");
        assert!(mx.is_some(), "gmail.com has mail");
    }
}
