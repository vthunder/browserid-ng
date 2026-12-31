//! Fetching over HTTP what a presentation or a domain's record points at.
//!
//! The addresses are written by strangers, so (spec §7.5): `https` only, no
//! redirects, public addresses only, a time and a size for each. And, for the
//! process as a whole, a number of fetches at once, a smaller number for any
//! one site, and an amount of memory for what is being read.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use browserid_core::discovery::SupportDocument;
use reqwest::Url;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, SemaphorePermit};

/// The longest address of a status list that is read, in bytes.
pub const STATUS_URL_MAX: usize = 2048;
/// Largest support document read.
pub const SUPPORT_DOCUMENT_MAX_BYTES: usize = 64 * 1024;

/// How long one fetch may take, all in all.
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
/// And one that asks for something to be done.
const POST_TIMEOUT: Duration = Duration::from_secs(15);
/// How long a fetch waits for its turn.
const TURN_TIMEOUT: Duration = Duration::from_secs(2);
/// Fetches at once.
const MOST_AT_ONCE: usize = 128;
/// Of them, for one site.
const MOST_PER_SITE: usize = 8;
/// Memory for what is being read, in KiB.
const ROOM_KIB: usize = 32 * 1024;

/// Why there is no answer.
#[derive(Debug)]
pub(crate) enum Failed {
    /// It was not asked: too much else is under way.
    Busy,
    /// It was asked and did not give what was wanted.
    NoAnswer(String),
}

impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failed::Busy => f.write_str("too many lookups are under way"),
            Failed::NoAnswer(why) => f.write_str(why),
        }
    }
}

/// What was fetched. It counts against the memory for fetches until dropped.
pub(crate) struct Body {
    pub(crate) bytes: Vec<u8>,
    _room: Vec<SemaphorePermit<'static>>,
}

fn room() -> &'static Semaphore {
    static ROOM: Semaphore = Semaphore::const_new(ROOM_KIB);
    &ROOM
}

/// Room for `bytes` more, if there is.
pub(crate) fn take_room(bytes: usize) -> Result<SemaphorePermit<'static>, Failed> {
    room().try_acquire_many(u32::try_from(bytes / 1024 + 1).unwrap_or(u32::MAX)).map_err(|_| Failed::Busy)
}

/// Whether an IP is a public unicast address, and so safe to fetch from.
/// `std`'s `is_global` is unstable, so the ranges are listed here.
pub(crate) fn is_global_ip(ip: IpAddr) -> bool {
    #[cfg(feature = "test-util")]
    if crate::testing::local() && ip.is_loopback() {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_documentation()
                // "This network"; carrier-grade NAT (100.64.0.0/10); protocol
                // assignments; benchmarks (198.18.0.0/15); multicast and up.
                || a == 0
                || (a == 100 && b & 0xc0 == 0x40)
                || (a, b, c) == (192, 0, 0)
                || (a == 198 && b & 0xfe == 18)
                || a >= 224)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let v4_at_the_end = || is_global_ip(IpAddr::V4(std::net::Ipv4Addr::from(((s[6] as u32) << 16) | s[7] as u32)));
            if v6.to_ipv4_mapped().is_some() || s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                // An IPv4 address as such, or through NAT64.
                return v4_at_the_end();
            }
            // Only 2000::/3 is public, without the tunnels that carry an IPv4
            // address (Teredo, 6to4) and the documentation's.
            s[0] & 0xe000 == 0x2000 && s[0] != 0x2002 && !(s[0] == 0x2001 && (s[1] == 0 || s[1] == 0xdb8))
        }
    }
}

/// Resolves names for the connections themselves, so the address that was
/// checked is the one connected to.
struct PublicOnly;

impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let ips = browserid_dnssec::names::resolve(name.as_str()).await?;
            if !ips.iter().all(|ip| is_global_ip(*ip)) {
                return Err("the host has an address that is not public".into());
            }
            Ok(Box::new(ips.into_iter().map(|ip| SocketAddr::new(ip, 0))) as reqwest::dns::Addrs)
        })
    }
}

fn client(allow_private: bool) -> &'static reqwest::Client {
    static CLIENTS: [OnceLock<reqwest::Client>; 2] = [OnceLock::new(), OnceLock::new()];
    CLIENTS[usize::from(allow_private)].get_or_init(|| {
        let b = reqwest::Client::builder()
            .timeout(FETCH_TIMEOUT)
            .connect_timeout(Duration::from_secs(3))
            // A redirect would point the fetch elsewhere after the checks.
            .redirect(reqwest::redirect::Policy::none())
            // Skip platform proxy detection — ~11s stall on macOS (bean 7g2q).
            .no_proxy()
            // Each host is asked seldom; an open connection is worth little.
            .pool_max_idle_per_host(0);
        let b = if allow_private { b } else { b.dns_resolver(Arc::new(PublicOnly)) };
        b.build().expect("failed to build the HTTP client")
    })
}

/// Whether `raw` may be fetched at all: `https`, and an address given as
/// such is a public one. (A name's addresses are checked when it is
/// connected to.) `allow_private` is for local development and tests.
fn check_url(raw: &str, allow_private: bool) -> Result<Url, String> {
    let url = Url::parse(raw).map_err(|e| format!("it is not a URL: {e}"))?;
    if allow_private {
        return Ok(url);
    }
    #[cfg(feature = "test-util")]
    let local = crate::testing::local() && url.host_str().is_some_and(|h| h.starts_with("127."));
    #[cfg(not(feature = "test-util"))]
    let local = false;
    if url.scheme() != "https" && !local {
        return Err("it is not https".into());
    }
    let ip = match url.host() {
        None => return Err("it has no host".into()),
        Some(url::Host::Domain(_)) => None,
        Some(url::Host::Ipv4(ip)) => Some(IpAddr::V4(ip)),
        Some(url::Host::Ipv6(ip)) => Some(IpAddr::V6(ip)),
    };
    if ip.is_some_and(|ip| !is_global_ip(ip)) {
        return Err("its host is not a public address".into());
    }
    Ok(url)
}

/// The rules for the address of a status list (spec §6.3), without asking
/// anybody: at most [`STATUS_URL_MAX`] bytes, `https` on its own port, no
/// query, no user, no fragment. Otherwise one list could be had under any
/// number of addresses.
pub fn check_status_url(uri: &str, allow_private: bool) -> Result<Url, String> {
    if uri.len() > STATUS_URL_MAX {
        return Err(format!("it is longer than {STATUS_URL_MAX} bytes"));
    }
    let url = check_url(uri, allow_private)?;
    if url.query().is_some() || url.fragment().is_some() || !url.username().is_empty() || url.password().is_some() {
        return Err("it has more than a host and a path".into());
    }
    if url.port().is_some() && url.scheme() == "https" && !allow_private {
        return Err("it names a port".into());
    }
    Ok(url)
}

/// The site a host belongs to: its last two labels, or the address.
fn site(host: &str) -> String {
    if host.starts_with('[') || host.parse::<IpAddr>().is_ok() {
        return host.to_string();
    }
    let host = host.trim_end_matches('.');
    let from = host.rmatch_indices('.').nth(1).map_or(0, |(i, _)| i + 1);
    host[from..].to_ascii_lowercase()
}

/// A turn to fetch from `host`: held while fetching.
async fn turn(host: &str) -> Result<(OwnedSemaphorePermit, SemaphorePermit<'static>), Failed> {
    static ALL: Semaphore = Semaphore::const_new(MOST_AT_ONCE);
    static SITES: OnceLock<Mutex<HashMap<String, Arc<Semaphore>>>> = OnceLock::new();
    let one = {
        let mut sites = SITES.get_or_init(Mutex::default).lock().unwrap();
        if sites.len() >= 1024 {
            sites.retain(|_, s| Arc::strong_count(s) > 1);
        }
        sites.entry(site(host)).or_insert_with(|| Arc::new(Semaphore::new(MOST_PER_SITE))).clone()
    };
    tokio::time::timeout(TURN_TIMEOUT, async {
        let one = one.acquire_owned().await.expect("never closed");
        (one, ALL.acquire().await.expect("never closed"))
    })
    .await
    .map_err(|_| Failed::Busy)
}

/// GETs `url`, already checked, up to `max` bytes.
pub(crate) async fn get(url: Url, max: usize, allow_private: bool) -> Result<Body, Failed> {
    let (status, body) = ask(client(allow_private).get(url.clone()), &url, max).await?;
    // (A redirect is not followed, and is no answer.)
    if !status.is_success() {
        tracing::debug!("fetch of {}: {status}", url.host_str().unwrap_or_default());
        return Err(Failed::NoAnswer("it could not be fetched".into()));
    }
    Ok(body)
}

/// Sends `request`, which one of the clients here made for `url`, already
/// checked, and reads what comes back, whatever its status.
async fn ask(request: reqwest::RequestBuilder, url: &Url, max: usize) -> Result<(reqwest::StatusCode, Body), Failed> {
    let _turn = turn(url.host_str().unwrap_or_default()).await?;
    // Why exactly goes to the log: the caller may be a stranger who chose
    // the address, and learns only that it did not work.
    let failed = |e: &dyn std::fmt::Display| {
        tracing::debug!("fetch of {}: {e}", url.host_str().unwrap_or_default());
        Failed::NoAnswer("it could not be fetched".into())
    };
    let mut resp = request.send().await.map_err(|e| failed(&e.without_url()))?;
    let (mut bytes, mut room) = (Vec::new(), Vec::new());
    // The length a server gives is not believed: what counts is what comes.
    while let Some(chunk) = resp.chunk().await.map_err(|e| failed(&e.without_url()))? {
        if bytes.len() + chunk.len() > max {
            return Err(Failed::NoAnswer(format!("it is larger than {max} bytes")));
        }
        // Read, decoded and parsed: about three copies.
        room.push(take_room(3 * chunk.len())?);
        bytes.extend_from_slice(&chunk);
    }
    Ok((resp.status(), Body { bytes, _room: room }))
}

/// POSTs JSON to an address somebody else wrote, under the same rules, and
/// gives the status and what came back, up to `max` bytes. For a service
/// that acts at a host a stranger named (a registry in a grant): it has
/// longer to answer than a lookup, since it may have some of its own to do.
pub async fn post_json(uri: &str, headers: &[(&str, &str)], json: String, max: usize, allow_private: bool) -> Result<(u16, Vec<u8>), String> {
    let url = check_url(uri, allow_private)?;
    let mut request = client(allow_private).post(url.clone()).timeout(POST_TIMEOUT).header("content-type", "application/json");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let (status, body) = ask(request.body(json), &url, max).await.map_err(|e| e.to_string())?;
    Ok((status.as_u16(), body.bytes))
}

/// GETs a small text under the same rules, from an address somebody else
/// wrote. A port and a query are allowed here.
pub async fn fetch_text(uri: &str, max: usize, allow_private: bool) -> Result<String, String> {
    let url = check_url(uri, allow_private)?;
    let body = get(url, max, allow_private).await.map_err(|e| e.to_string())?;
    String::from_utf8(body.bytes).map_err(|_| "it is not text".to_string())
}

/// The support document served at `host`. When it is fetched from a `host=`
/// for another issuer, `issuer` names that issuer (`?domain=<issuer>`), so a
/// host that serves many can answer with that issuer's keys.
///
/// `allow_http` is for local development: private hosts too, and plain HTTP
/// if there is no HTTPS.
pub async fn fetch_support_document(host: &str, issuer: Option<&str>, allow_http: bool) -> Result<SupportDocument, String> {
    let query = match issuer {
        None => String::new(),
        Some(i) if !i.is_empty() && i.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') => format!("?domain={}", i.to_ascii_lowercase()),
        Some(i) => return Err(format!("bad issuer name {i:?}")),
    };
    let at = |scheme: &str| check_url(&format!("{scheme}://{host}/.well-known/browserid{query}"), allow_http);
    #[cfg(feature = "test-util")]
    let scheme = if crate::testing::local() && host.starts_with("127.") { "http" } else { "https" };
    #[cfg(not(feature = "test-util"))]
    let scheme = "https";
    let body = match get(at(scheme)?, SUPPORT_DOCUMENT_MAX_BYTES, allow_http).await {
        Err(_) if allow_http => get(at("http")?, SUPPORT_DOCUMENT_MAX_BYTES, true).await,
        done => done,
    }
    .map_err(|e| e.to_string())?;
    serde_json::from_slice(&body.bytes).map_err(|e| format!("invalid JSON: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_address_of_a_list_is_a_host_and_a_path() {
        let ok = |uri: &str| check_status_url(uri, false).is_ok();
        assert!(ok("https://idp.example/.well-known/browserid-status"));
        assert!(ok("https://idp.example:443/status/tenant.example"));
        assert!(ok(&format!("https://idp.example/{}", "x".repeat(STATUS_URL_MAX - 20))));
        for no in [
            "https://idp.example/list?1",
            "https://idp.example/list?",
            "https://idp.example/list#1",
            "https://a@idp.example/list",
            "https://idp.example:8443/list",
            "http://idp.example/list",
            "ftp://idp.example/list",
            "https://127.0.0.1/list",
            "https://[::1]/list",
            "https://[::ffff:10.0.0.1]/list",
            "/list",
            &format!("https://idp.example/{}", "x".repeat(STATUS_URL_MAX)),
        ] {
            assert!(!ok(no), "{no}");
        }
        assert!(check_status_url("http://127.0.0.1:3000/.well-known/browserid-status", true).is_ok());
        assert!(check_status_url("http://127.0.0.1:3000/list?1", true).is_err());
    }

    #[test]
    fn only_public_addresses() {
        for yes in ["9.9.9.9", "192.0.1.1", "100.128.0.1", "2620:fe::fe", "2001:4860::8888", "::ffff:9.9.9.9", "64:ff9b::909:909"] {
            assert!(is_global_ip(yes.parse().unwrap()), "{yes}");
        }
        for no in [
            "0.0.0.0", "0.1.2.3", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.169.254", "172.16.0.1", "192.0.0.1", "192.168.0.1", "198.19.0.1", "203.0.113.1", "224.0.0.1", "240.0.0.1", "255.255.255.255",
            "::", "::1", "::7f00:1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:a00:1::", "2001::1", "2001:db8::1", "fc00::1", "fe80::1", "fec0::1", "ff02::1",
        ] {
            assert!(!is_global_ip(no.parse().unwrap()), "{no}");
        }
    }

    #[test]
    fn a_site_is_the_last_two_labels() {
        for (host, is) in [("a.b.evil.test", "evil.test"), ("Evil.test.", "evil.test"), ("localhost", "localhost"), ("192.0.2.1", "192.0.2.1"), ("[::1]", "[::1]")] {
            assert_eq!(site(host), is);
        }
    }

    #[tokio::test]
    async fn names_with_private_addresses_are_not_connected_to() {
        assert!(fetch_text("https://localhost/x", 10, false).await.is_err());
        for uri in ["https://localhost/x", "https://10.0.0.1/x", "http://idp.example/x"] {
            assert!(post_json(uri, &[], "{}".into(), 10, false).await.is_err(), "{uri}");
        }
        use reqwest::dns::Resolve;
        assert!(PublicOnly.resolve("localhost".parse().unwrap()).await.is_err());
    }
}
