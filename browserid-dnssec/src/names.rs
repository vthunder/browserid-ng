//! Addresses of host names: where a server is, never who it is.
//!
//! The names are often chosen by strangers, and their name servers may never
//! answer. The system's resolver holds a thread until it gives up, and a
//! process has a limited number of those. This one holds none, and gives up
//! after [`RESOLVE_TIMEOUT`].

use std::net::IpAddr;
use std::time::Duration;

use hickory_resolver::config::LookupIpStrategy;
use hickory_resolver::TokioResolver;

/// How long a name may take.
pub const RESOLVE_TIMEOUT: Duration = Duration::from_secs(2);

/// The addresses of `host`, a name or an address itself, by the system's
/// settings.
pub async fn resolve(host: &str) -> Result<Vec<IpAddr>, String> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let look = async {
        #[cfg(any(test, feature = "test-util"))]
        if bare.ends_with(".silent.test") {
            // Tests: a name whose servers never answer.
            std::future::pending::<()>().await;
        }
        // Built anew each time: it follows a changed configuration, and its
        // sockets belong to the runtime that asks.
        let mut builder = TokioResolver::builder_tokio().map_err(|e| format!("resolver settings: {e}"))?;
        let opts = builder.options_mut();
        opts.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        opts.timeout = Duration::from_secs(1);
        // A full name, so that no search domain is tried.
        let name = format!("{}.", bare.trim_end_matches('.'));
        let resolver = builder.build().map_err(|e| format!("resolver settings: {e}"))?;
        let found = resolver.lookup_ip(name).await.map_err(|e| e.to_string())?;
        Ok::<_, String>(found.iter().collect::<Vec<_>>())
    };
    match tokio::time::timeout(RESOLVE_TIMEOUT, look).await {
        Ok(Ok(found)) if found.is_empty() => Err("it has no address".into()),
        Ok(done) => done,
        Err(_) => Err("its name servers did not answer in time".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn addresses_and_this_host_need_nobody() {
        assert_eq!(resolve("192.0.2.7").await.unwrap(), ["192.0.2.7".parse::<IpAddr>().unwrap()]);
        assert_eq!(resolve("[::1]").await.unwrap(), ["::1".parse::<IpAddr>().unwrap()]);
        assert!(resolve("localhost").await.unwrap().iter().all(IpAddr::is_loopback));
    }

    #[tokio::test]
    async fn a_name_that_hangs_is_given_up_on() {
        let at = std::time::Instant::now();
        assert!(resolve("a.silent.test").await.unwrap_err().contains("in time"));
        assert!(at.elapsed() < RESOLVE_TIMEOUT + Duration::from_secs(1));
    }
}
