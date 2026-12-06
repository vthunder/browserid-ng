//! Security audit 2026-11, WS6 — discovery fails closed (threat-model B1,
//! spec §3.2 step 4; WS1 candidate D14).
//!
//! Only an authenticated denial means "no issuer → fallback". A transport
//! failure is not an answer: reading it as a denial lets a network attacker
//! who can merely block the attester demote every issuer to the fallback
//! path.
//!
//! Report: docs/security-audit-2026-11-ws6-core-verifier.md.
//!
//! The attester here is a loopback port nothing listens on: every attempt
//! fails at TCP connect, so the one-retry budget (D14, Q2 (b)) is exercised
//! without any network.

use std::sync::Arc;

use browserid_core::{DnssecStatus, KeyPair};
use browserid_dnssec::{DnsFetcher, Resolver, TcpProofSource, TrustConfig};

/// A fetcher whose attester nothing listens on. A key is pinned, so the
/// only thing missing is an answer.
fn dead_attester() -> DnsFetcher {
    let trust = TrustConfig::new(vec![KeyPair::from_seed(&[9; 32]).unwrap().public_key()]).unwrap();
    let attester = Arc::new(TcpProofSource::new("127.0.0.1:1".parse().unwrap()));
    DnsFetcher::with_resolver("127.0.0.1:1", "dns.google")
        .unwrap()
        .with_issuer_resolver(Resolver::new(trust, Some(attester), None))
}

#[tokio::test]
async fn d14_transport_failure_is_not_a_denial() {
    let r = dead_attester().lookup("sandmill.org").await;
    assert_eq!(r.dnssec_status, DnssecStatus::Bogus, "a transport failure must hard-reject, never demote the domain to fallback");
    assert!(r.record.is_none());
}

/// The same demotion through the verifier-facing resolver: it must not
/// report `NotPrimary` (the fallback signal) when no answer arrived.
#[tokio::test]
async fn d14_resolve_issuer_record_does_not_report_not_primary_on_transport_failure() {
    let r = browserid_dnssec::resolve_issuer_record(&dead_attester(), "sandmill.org").await;
    assert!(matches!(r, Err(browserid_dnssec::ResolveError::Bogus)), "expected a hard reject, got {r:?}");
}

/// The retry is bounded: two connect-refused attempts complete well inside
/// the budget plus one query timeout — the lookup must not stall.
#[tokio::test]
async fn d14_retry_once_within_budget_then_reject() {
    let started = std::time::Instant::now();
    let r = dead_attester().lookup("sandmill.org").await;
    assert_eq!(r.dnssec_status, DnssecStatus::Bogus);
    assert!(
        started.elapsed() < browserid_dnssec::resolver::TRANSPORT_RETRY_BUDGET + std::time::Duration::from_secs(6),
        "lookup took {:?}", started.elapsed()
    );
}

/// A fetcher with no attester configured rejects; it does not deny.
#[tokio::test]
async fn no_attester_configured_is_a_reject() {
    let f = DnsFetcher::with_resolver("127.0.0.1:1", "dns.google").unwrap();
    assert_eq!(f.lookup("sandmill.org").await.dnssec_status, DnssecStatus::Bogus);
}
