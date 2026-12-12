//! Access-presentation verification for BrowserID-NG (device-cert model)
//!
//! Provides HTTP-based domain discovery and DNSSEC-rooted verification of a
//! presentation read by type (spec §6.1): the four objects
//! `access_cert~assertion~warrant~config_cert`, or the seven a managed agent
//! presents, with one `agent_record~config_cert~registration` link between
//! the assertion and the warrant.

use browserid_core::{
    chain::{StatusSubject, VerifiedChain},
    discovery::{SupportDocument, SupportDocumentFetcher},
    BindingSet, ChainPresentation, Error as CoreError, RecordBundle, Result as CoreResult, ScopeEntry,
    StatusListToken, StatusRef,
};
use reqwest::blocking::Client;
use std::collections::HashMap;
use std::sync::{OnceLock, RwLock};
use std::time::Duration;


/// HTTP-based support document fetcher.
///
/// The target host is the DNS record's `host=` value — chosen by whoever
/// signs the domain — and the fetch runs on every verification of a
/// primary-issued bundle, so it follows the SSRF rules of spec §6.3 (audit
/// 2026-11 W6-5): no redirects, only globally routable addresses (checked
/// after resolution, production client), a connect/read timeout and a
/// capped body. `allow_http()` (localhost dev and tests) keeps the
/// redirect and size rules but admits loopback.
pub struct HttpFetcher {
    client: Client,
    require_https: bool,
}

/// Largest support document the fetcher reads.
pub const SUPPORT_DOCUMENT_MAX_BYTES: usize = 64 * 1024;

impl HttpFetcher {
    fn client() -> Client {
        Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .build()
            .expect("Failed to create HTTP client")
    }

    /// Create a new HTTP fetcher
    pub fn new() -> Self {
        Self {
            client: Self::client(),
            require_https: true,
        }
    }

    /// Create a fetcher that allows HTTP (for testing/local development)
    pub fn allow_http() -> Self {
        Self {
            client: Self::client(),
            require_https: false,
        }
    }

    /// Production rule: every address the host resolves to is globally
    /// routable. (Resolution happens again inside reqwest; pinning the
    /// checked address into the connection is a future hardening, as for
    /// `validate_status_url`.)
    fn check_public(&self, domain: &str) -> CoreResult<()> {
        if !self.require_https {
            return Ok(());
        }
        let url = reqwest::Url::parse(&format!("https://{domain}/")).map_err(|e| CoreError::DiscoveryFailed {
            domain: domain.to_string(),
            reason: format!("bad host: {e}"),
        })?;
        let host = url.host_str().ok_or_else(|| CoreError::DiscoveryFailed {
            domain: domain.to_string(),
            reason: "no host".into(),
        })?;
        let port = url.port_or_known_default().unwrap_or(443);
        let addrs: Vec<std::net::SocketAddr> = std::net::ToSocketAddrs::to_socket_addrs(&(host, port))
            .map_err(|e| CoreError::DiscoveryFailed {
                domain: domain.to_string(),
                reason: format!("resolve: {e}"),
            })?
            .collect();
        if addrs.is_empty() {
            return Err(CoreError::DiscoveryFailed { domain: domain.to_string(), reason: "did not resolve".into() });
        }
        if addrs.iter().any(|a| !is_global_ip(a.ip())) {
            return Err(CoreError::DiscoveryFailed {
                domain: domain.to_string(),
                reason: "host resolves to a non-global address".into(),
            });
        }
        Ok(())
    }
}

/// Read at most `SUPPORT_DOCUMENT_MAX_BYTES` of a response body.
fn read_capped_blocking(mut response: reqwest::blocking::Response) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut buf = Vec::new();
    let mut limited = (&mut response).take(SUPPORT_DOCUMENT_MAX_BYTES as u64 + 1);
    limited.read_to_end(&mut buf)?;
    if buf.len() > SUPPORT_DOCUMENT_MAX_BYTES {
        return Err(std::io::Error::other(format!("support document exceeds {SUPPORT_DOCUMENT_MAX_BYTES} bytes")));
    }
    Ok(buf)
}

impl SupportDocumentFetcher for HttpFetcher {
    fn fetch(&self, domain: &str) -> CoreResult<SupportDocument> {
        self.fetch_for(domain, None)
    }
}

impl HttpFetcher {
    /// Fetch the support document served at `domain`. When the document is
    /// being fetched from a `host=` on behalf of another issuer, `issuer`
    /// names that issuer (`?domain=<issuer>`), so a host that serves many
    /// issuers can answer with that issuer's keys.
    pub fn fetch_for(&self, domain: &str, issuer: Option<&str>) -> CoreResult<SupportDocument> {
        self.check_public(domain)?;
        let query = match issuer {
            None => String::new(),
            Some(i) if !i.is_empty() && i.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') => {
                format!("?domain={}", i.to_ascii_lowercase())
            }
            Some(i) => {
                return Err(CoreError::DiscoveryFailed { domain: domain.to_string(), reason: format!("bad issuer name {i:?}") })
            }
        };
        // Try HTTPS first, then HTTP if allowed
        let https_url = format!("https://{}/.well-known/browserid{}", domain, query);
        let http_url = format!("http://{}/.well-known/browserid{}", domain, query);

        let response = self.client.get(&https_url).send();

        let response = match response {
            Ok(r) if r.status().is_success() => r,
            _ if !self.require_https => {
                // Try HTTP as fallback
                self.client.get(&http_url).send().map_err(|e| {
                    CoreError::DiscoveryFailed {
                        domain: domain.to_string(),
                        reason: format!("HTTP request failed: {}", e),
                    }
                })?
            }
            Ok(r) => {
                return Err(CoreError::DiscoveryFailed {
                    domain: domain.to_string(),
                    reason: format!("HTTP error: {}", r.status()),
                });
            }
            Err(e) => {
                return Err(CoreError::DiscoveryFailed {
                    domain: domain.to_string(),
                    reason: format!("HTTPS request failed: {}", e),
                });
            }
        };

        if !response.status().is_success() {
            return Err(CoreError::DiscoveryFailed {
                domain: domain.to_string(),
                reason: format!("HTTP error: {}", response.status()),
            });
        }

        let bytes = read_capped_blocking(response).map_err(|e| CoreError::DiscoveryFailed {
            domain: domain.to_string(),
            reason: format!("read failed: {}", e),
        })?;
        let doc: SupportDocument = serde_json::from_slice(&bytes).map_err(|e| CoreError::DiscoveryFailed {
            domain: domain.to_string(),
            reason: format!("Invalid JSON: {}", e),
        })?;

        Ok(doc)
    }
}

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
    /// Cache of verified foreign list tokens, keyed by URI (see
    /// `AppState::status_lists`)
    pub cache: &'a RwLock<HashMap<String, StatusListToken>>,
    /// Relax the SSRF guard on foreign status fetches (audit H1) to permit
    /// `http` and private/loopback hosts. MUST be `false` in production; set
    /// `true` only for localhost dev and tests, where status authorities are
    /// served on `127.0.0.1`.
    pub allow_private_hosts: bool,
}

pub fn status_http() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            // Do not follow redirects: a status URI is validated (below) before
            // the request, and a redirect would let the target re-point the
            // fetch at an internal host after the check (SSRF, audit H1).
            .redirect(reqwest::redirect::Policy::none())
            // Skip platform proxy detection — ~11s stall on macOS (bean 7g2q).
            .no_proxy()
            .build()
            .expect("failed to build status HTTP client")
    })
}

/// Ceiling on how long we honor a foreign issuer's status list, regardless of
/// the `ttl` it declares (audit M3). Matches the reference 5-minute cache window.
const MAX_FOREIGN_STATUS_TTL: i64 = 300;

/// Cap on the number of foreign status lists cached at once (audit M4). The
/// cache is keyed by an attacker-authored URI, so it must be bounded; at the cap
/// we drop stale entries and, failing that, skip caching rather than grow without
/// limit.
const MAX_STATUS_CACHE_ENTRIES: usize = 1024;

/// Max bytes read from a foreign status list before rejecting (audit H1/M4).
/// A status list is a zlib-compressed, base64url bitstring; the decompressor is
/// separately capped at 4 MiB (`status.rs`), so a few MiB of transport is ample
/// and bounds a malicious server's response.
const MAX_STATUS_BODY: usize = 4 * 1024 * 1024;

/// How long a FAILED foreign status fetch is remembered (audit M4 follow-up).
/// Without this, a blackholed URI stalls every request for the full client
/// timeout (5s) — unauthenticated amplification via `/verify` and
/// `/guestbook`. Remembering the failure briefly turns repeats into instant
/// rejects; correctness is unchanged (fail-closed either way), only the stall
/// goes. Short, so a recovering authority is retried quickly.
const NEGATIVE_STATUS_TTL: Duration = Duration::from_secs(30);

/// The negative cache itself: uri → (failed_at, reason). Process-wide (the
/// failure of a URI is not per-AppState) and bounded like the positive cache —
/// the key is attacker-authored.
fn negative_status_cache() -> &'static RwLock<HashMap<String, (std::time::Instant, String)>> {
    static CACHE: OnceLock<RwLock<HashMap<String, (std::time::Instant, String)>>> =
        OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn negative_status_record(uri: &str, reason: &str) {
    let mut neg = negative_status_cache().write().unwrap();
    if neg.len() >= MAX_STATUS_CACHE_ENTRIES && !neg.contains_key(uri) {
        neg.retain(|_, (at, _)| at.elapsed() < NEGATIVE_STATUS_TTL);
    }
    if neg.len() < MAX_STATUS_CACHE_ENTRIES || neg.contains_key(uri) {
        neg.insert(uri.to_string(), (std::time::Instant::now(), reason.to_string()));
    }
}

/// SSRF guard (audit H1): a foreign status-list URI is attacker-authored (it
/// rides in the certs of a self-minted bundle), so before fetching it we require
/// `https` and reject any host that resolves to a non-global address
/// (loopback / private / link-local / ULA / unspecified / multicast). Combined
/// with the no-redirect client this stops a presentation from steering the
/// verifier at cloud metadata endpoints or internal services.
///
/// Residual: resolution here and the client's own resolution are distinct
/// lookups (a TOCTOU rebinding window). The no-redirect policy and the
/// authenticated-issuer binding downstream bound the impact; pinning the checked
/// IP into the connection would close it fully and is a future hardening.
pub async fn validate_status_url(uri: &str, allow_private: bool) -> Result<(), String> {
    if allow_private {
        // Localhost dev / tests: status authorities run on 127.0.0.1 over http.
        return Ok(());
    }
    let url = reqwest::Url::parse(uri).map_err(|e| format!("bad status uri '{uri}': {e}"))?;
    if url.scheme() != "https" {
        return Err(format!("status uri '{uri}' is not https"));
    }
    let host = url.host_str().ok_or_else(|| format!("status uri '{uri}' has no host"))?;
    let port = url.port_or_known_default().unwrap_or(443);

    // Resolve and require every resolved address to be globally routable.
    let addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("resolve '{host}': {e}"))?;
    let mut any = false;
    for addr in addrs {
        any = true;
        if !is_global_ip(addr.ip()) {
            return Err(format!("status host '{host}' resolves to non-global address {}", addr.ip()));
        }
    }
    if !any {
        return Err(format!("status host '{host}' did not resolve"));
    }
    Ok(())
}

/// Whether an IP is safe to fetch from — i.e. not loopback, private, link-local,
/// unique-local, unspecified, or multicast. `std`'s `is_global` is unstable, so
/// we enumerate the non-global ranges explicitly.
fn is_global_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast()
                // 100.64.0.0/10 carrier-grade NAT
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 0x40))
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_global_ip(std::net::IpAddr::V4(v4));
            }
            let seg0 = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // fc00::/7 unique-local
                || (seg0 & 0xfe00) == 0xfc00
                // fe80::/10 link-local
                || (seg0 & 0xffc0) == 0xfe80)
        }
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

/// Read a response body into a String, rejecting once more than `max` bytes
/// have arrived (streaming-safe — does not trust `Content-Length`).
pub async fn read_capped(mut resp: reqwest::Response, max: usize) -> Result<String, String> {
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if buf.len() + chunk.len() > max {
            return Err(format!("response exceeds {max} bytes"));
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf).map_err(|e| e.to_string())
}

/// Fresh (cache-busting) foreign-status check, for the post-revocation
/// confirmation path (browserid-ng-ft55): evict any cached list for the
/// ref's uri first, so a just-flipped bit is never masked by a younger-
/// than-TTL cache entry. The fresh fetch re-verifies and re-caches.
pub async fn check_foreign_status_fresh(
    r: &StatusRef,
    discoverer: &impl crate::discovery::Discoverer,
    cache: &RwLock<HashMap<String, StatusListToken>>,
    allow_private: bool,
) -> Result<bool, String> {
    cache.write().unwrap().remove(&r.uri);
    negative_status_cache().write().unwrap().remove(&r.uri);
    check_foreign_status(r, discoverer, cache, allow_private).await
}

/// Check a foreign status ref fail-closed: `Ok(revoked)`, or `Err` when the
/// check cannot be made (which the caller MUST treat as a rejection).
async fn check_foreign_status(
    r: &StatusRef,
    discoverer: &impl crate::discovery::Discoverer,
    cache: &RwLock<HashMap<String, StatusListToken>>,
    allow_private: bool,
) -> Result<bool, String> {
    let token = fetch_foreign_status_list(&r.uri, discoverer, cache, allow_private).await?;
    Ok(token.is_revoked(r.idx))
}

/// Fetch the VERIFIED status list published at `uri`, serving from the cache
/// while fresh. Every returned token has passed the full authority chain:
/// SSRF-guarded fetch, issuer == URI host, signature under the issuer's
/// discovered key, freshness cap. Shared by the in-process revocation checks
/// above and by `GET /status/proxy` (bean 6u70), which re-serves the token to
/// RP pages — the verification is what keeps that endpoint from being an open
/// proxy: it can only ever emit a valid, issuer-signed status list.
pub async fn fetch_foreign_status_list(
    uri: &str,
    discoverer: &impl crate::discovery::Discoverer,
    cache: &RwLock<HashMap<String, StatusListToken>>,
    allow_private: bool,
) -> Result<StatusListToken, String> {
    // Fresh cached list → answer without network. (Scoped: the guard must not
    // live across an await.)
    {
        let lists = cache.read().unwrap();
        if let Some(tok) = lists.get(uri) {
            if tok.is_fresh_capped(0, MAX_FOREIGN_STATUS_TTL) {
                return Ok(tok.clone());
            }
        }
    }

    // Recently failed → refuse instantly instead of stalling on the network
    // again (audit M4 follow-up; still fail-closed).
    {
        let neg = negative_status_cache().read().unwrap();
        if let Some((at, reason)) = neg.get(uri) {
            if at.elapsed() < NEGATIVE_STATUS_TTL {
                return Err(format!("{reason} (cached failure)"));
            }
        }
    }

    match fetch_foreign_status_list_uncached(uri, discoverer, cache, allow_private).await {
        Ok(tok) => {
            negative_status_cache().write().unwrap().remove(uri);
            Ok(tok)
        }
        Err(e) => {
            negative_status_record(uri, &e);
            Err(e)
        }
    }
}

/// The un-negative-cached fetch path — every `Err` from here is recorded by
/// the wrapper above.
async fn fetch_foreign_status_list_uncached(
    uri: &str,
    discoverer: &impl crate::discovery::Discoverer,
    cache: &RwLock<HashMap<String, StatusListToken>>,
    allow_private: bool,
) -> Result<StatusListToken, String> {

    // SSRF guard: validate the attacker-authored URI before touching the network.
    validate_status_url(uri, allow_private).await?;

    let resp = status_http()
        .get(uri)
        .send()
        .await
        .and_then(|resp| resp.error_for_status())
        .map_err(|e| format!("fetch {uri}: {e}"))?;

    // Read the body with a hard cap so a malicious server can't stream unbounded
    // data into the verifier (audit H1/M4).
    let body = read_capped(resp, MAX_STATUS_BODY)
        .await
        .map_err(|e| format!("read {uri}: {e}"))?;
    let token = StatusListToken::parse(body.trim()).map_err(|e| e.to_string())?;

    let iss = token.claims().iss.clone();
    let (keys, _) = status_authority_keys(uri, &iss, discoverer).await?;
    token.verify_issuer(&keys, uri).map_err(|e| e.to_string())?;
    if !token.is_fresh_capped(0, MAX_FOREIGN_STATUS_TTL) {
        return Err(format!("status list {uri} is stale"));
    }

    {
        // Bounded insert (audit M4): keep the cache from growing without limit
        // under attacker-supplied URIs. Evict stale entries first; if still at
        // the cap, skip caching this one (correctness is unaffected — the next
        // request just re-fetches).
        let mut lists = cache.write().unwrap();
        if lists.len() >= MAX_STATUS_CACHE_ENTRIES && !lists.contains_key(uri) {
            lists.retain(|_, t| t.is_fresh_capped(0, MAX_FOREIGN_STATUS_TTL));
        }
        if lists.len() < MAX_STATUS_CACHE_ENTRIES || lists.contains_key(uri) {
            lists.insert(uri.to_string(), token.clone());
        }
    }
    Ok(token)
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

    // §6.4 step 1b: the config cert's issuer, DNSSEC-resolved and required
    // authoritative for the grantor's domain.
    let (config_key, config_host) = match resolve_conformant(
        discoverer,
        accepted_fallbacks,
        &grantor_domain,
        &cc_iss,
    )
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
) -> Result<browserid_core::IssuerKeys, String> {
    resolve_conformant(discoverer, accepted_fallbacks, domain, iss).await.map(|(k, _)| k)
}

/// [`resolve_conformant_key`] plus the ISSUER's DNSSEC-declared `host=`
/// serving host (`None` when the issuer serves its own surface) — the second
/// host a cert's `status.uri` may name (§6.3, [`uri_matches_issuer`]).
async fn resolve_conformant(
    discoverer: &impl crate::discovery::Discoverer,
    accepted_fallbacks: &[String],
    domain: &str,
    iss: &str,
) -> Result<(browserid_core::IssuerKeys, Option<String>), String> {
    let disc = discoverer
        .discover(domain)
        .await
        .map_err(|e| format!("discovery failed: {e}"))?;
    let (key_doc, serving_host) = if disc.is_primary {
        if iss != domain {
            return Err(format!("issuer '{iss}' is not authorized for primary domain '{domain}'"));
        }
        (disc.document, disc.serving_host)
    } else {
        if !accepted_fallbacks.iter().any(|f| f == iss) {
            return Err(format!("issuer '{iss}' is not an accepted fallback"));
        }
        if iss == disc.authoritative_domain {
            (disc.document, disc.serving_host)
        } else {
            let fb = discoverer
                .discover(iss)
                .await
                .map_err(|e| format!("fallback discovery failed: {e}"))?;
            (fb.document, fb.serving_host)
        }
    };
    let key = key_doc.issuer_keys.ok_or_else(|| "issuer has no key".to_string())?;
    Ok((key, serving_host))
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

    let (access_key, access_host) =
        resolve_conformant(discoverer, accepted_fallbacks, &email_domain, &iss).await?;
    // Reuse only when the grantor is the SAME identity domain under the SAME
    // issuer; otherwise resolve the grantor's IdP with the same conformance
    // rule applied to the grantor's domain.
    let (config_key, config_host) = if cc_iss == iss && grantor_domain == email_domain {
        (access_key.clone(), access_host.clone())
    } else {
        resolve_conformant(discoverer, accepted_fallbacks, &grantor_domain, &cc_iss).await?
    };

    // Each link: the manager's issuer, authoritative for the manager's
    // domain, and the registry's keys for the registration.
    struct LinkKeys {
        manager_iss: String,
        manager_key: browserid_core::IssuerKeys,
        manager_host: Option<String>,
        registry_uri: String,
        registry_key: browserid_core::IssuerKeys,
    }
    let mut links: Vec<LinkKeys> = Vec::with_capacity(pres.links.len());
    for link in &pres.links {
        let manager_domain = browserid_core::identity::email_domain(&link.record.claims().manager)
            .ok_or("agent record manager is not an email")?
            .to_string();
        let manager_iss = link.config_cert.claims().iss.clone();
        let (manager_key, manager_host) =
            resolve_conformant(discoverer, accepted_fallbacks, &manager_domain, &manager_iss)
                .await
                .map_err(|e| format!("manager: {e}"))?;
        // §6.3: the registration is signed by whatever signs the status
        // list at its `status.uri`, and verifies under the keys that list
        // verifies under. (Core checks that the URI is the root warrant's
        // and that the registration's `iss` is its host.)
        let registry_uri = link.registration.claims().status.uri.clone();
        let registry_key = registry_keys(&registry_uri, discoverer, &status)
            .await
            .map_err(|e| format!("registration: the registry at {registry_uri} did not resolve: {e}"))?;
        links.push(LinkKeys { manager_iss, manager_key, manager_host, registry_uri, registry_key });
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

    // §6.3: each CERT's status authority must be its own issuer (W6-4); the
    // warrant's is signer-chosen and bound by the list-signer rule below, and
    // the registration's is the warrant's (core, §6.1 step 6e).
    check_cert_status_host("access cert", &v.access.access_status, &iss, access_host.as_deref())?;
    check_cert_status_host("config cert", &v.access.config_status, &cc_iss, config_host.as_deref())?;
    for (verified, keys) in v.links.iter().zip(&links) {
        check_cert_status_host(
            "manager config cert",
            &verified.config_status,
            &keys.manager_iss,
            keys.manager_host.as_deref(),
        )?;
    }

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
