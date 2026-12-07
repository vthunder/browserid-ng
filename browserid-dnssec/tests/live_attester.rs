//! Against the deployed reference attester (spec Appendix B). Needs the
//! network, so it is ignored by default:
//!
//! ```text
//! cargo test -p browserid-dnssec --test live_attester -- --ignored --nocapture
//! ```

use std::sync::Arc;

use browserid_dnssec::{ProofSource, Resolver, TcpProofSource, TrustConfig, REFERENCE_ATTESTER_ADDR, REFERENCE_ATTESTER_KEY};

fn resolver() -> Resolver {
    let trust = TrustConfig::from_key_list(REFERENCE_ATTESTER_KEY).unwrap();
    let attester: Arc<dyn ProofSource> = Arc::new(TcpProofSource::from_host(REFERENCE_ATTESTER_ADDR).unwrap());
    let real: Arc<dyn ProofSource> = Arc::new(TcpProofSource::from_host("8.8.8.8:53").unwrap());
    Resolver::new(trust, Some(attester), Some(real))
}

/// A domain with no `v=browserid2` record gets an authenticated answer (a
/// denial), not an error: the built-in key validates what the attester signs.
#[tokio::test]
#[ignore = "needs the network and the deployed attester"]
async fn the_reference_attester_answers_under_the_built_in_key() {
    let resolved = resolver().resolve("example.com").await.expect("an authenticated answer");
    println!("example.com: {:?}", resolved.proven);
}

/// `LIVE_ISSUER=<domain>`: a domain that publishes a record resolves to it.
#[tokio::test]
#[ignore = "needs the network, the deployed attester and LIVE_ISSUER"]
async fn a_published_issuer_resolves() {
    let Ok(domain) = std::env::var("LIVE_ISSUER") else { return };
    let resolved = resolver().resolve(&domain).await.expect("an authenticated answer");
    println!("{domain}: {:?}", resolved.proven);
}
