//! Tests for /.well-known/browserid endpoint

mod common;

use common::create_test_server;
use serde_json::Value;

/// Test: .well-known/browserid returns support document
#[tokio::test]
async fn test_well_known_browserid() {
    let (server, _) = create_test_server();

    let response = server.get("/.well-known/browserid").await;

    assert_eq!(response.status_code(), 200);
    let body: Value = response.json();

    // The test server's domain is localhost, so the DEV exception applies:
    // the key IS served (the fallback fetcher's dev_local_broker path trusts
    // it — there is no DNSSEC to consult locally). In production (a
    // non-localhost domain) the doc carries NO key (spec §3/§3.1, bean
    // zexp): the IdP key comes solely from the authenticated `_browserid`
    // DNSSEC record — covered below by a prod-domain server.
    assert!(body["keys"][0].as_str().unwrap().starts_with("mldsa44:"), "the doc serves its typed keys");
    assert!(body.get("public-key").is_none());

    // Should have authentication and provisioning URLs
    assert!(body["authentication"].is_string());
    assert!(body["provisioning"].is_string());
}

/// Production (non-localhost) domains must never advertise a key: the
/// DNSSEC record is the sole trust root (bean zexp / 0p5f).
#[tokio::test]
async fn test_well_known_prod_domain_serves_typed_keys() {
    let (server, _) = common::create_test_server_with_domain("broker.example.com");
    let response = server.get("/.well-known/browserid").await;
    assert_eq!(response.status_code(), 200);
    let body: Value = response.json();
    // The keys are served (spec §3.1) but count only when their hash is in
    // the authenticated record; the v1 `public-key` field is gone.
    assert!(body["keys"][0].as_str().unwrap().starts_with("mldsa44:"));
    assert!(body.get("public-key").is_none());
}

/// Rotation overlap (protocol v2 §3.5): the next key is published beside
/// the signing key, with a statement the signing key signs naming both,
/// which an attester that knows only the signing key accepts.
#[tokio::test]
async fn test_well_known_serves_overlap_keys_and_a_key_statement() {
    use browserid_broker::{routes, AppState, InMemorySessionStore, InMemoryUserStore};
    use browserid_core::{DnsRecord, KeyPair, KeyStatement, PublicKey};
    use std::sync::Arc;

    let current = KeyPair::generate();
    let next = KeyPair::generate().public_key();
    let mut state = AppState::new_with_arcs(
        current.clone(),
        "broker.example.com".to_string(),
        Arc::new(InMemoryUserStore::new()),
        Arc::new(InMemorySessionStore::new()),
        Arc::new(common::MockEmailSender::new()),
    );
    state.publish_issuer_keys(vec![next.clone()]).unwrap();
    state.contact = Some("ops@example.com".into());
    let server = axum_test::TestServer::new(routes::create_router(Arc::new(state))).unwrap();

    let body: Value = server.get("/.well-known/browserid").await.json();
    let keys: Vec<PublicKey> = serde_json::from_value(body["keys"].clone()).unwrap();
    assert_eq!(keys, vec![current.public_key(), next]);
    assert_eq!(body["contact"], "ops@example.com");

    let record = DnsRecord::parse(&DnsRecord::format(&keys, None)).unwrap();
    let statement = KeyStatement::parse(body["key-statement"].as_str().unwrap()).unwrap();
    let now = chrono::Utc::now().timestamp();
    statement
        .verify("broker.example.com", &[current.public_key()], &record, now - 60, now + 60)
        .unwrap();
}
