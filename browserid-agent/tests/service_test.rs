//! A service at a hosted domain, end to end against a real provider: its
//! admin registers the key it printed; it fetches its certificates, mints,
//! signs its own grant and presents as itself; a verifier accepts that under
//! the domain's key; and it is stopped when the entry is disabled.

use std::sync::Arc;

use browserid_agent::service::{self, ServiceKeys};
use browserid_broker::store::{RosterService, RosterState, TenantStatus, UserStore};
use browserid_broker::tenant_keys::KeystoreKey;
use browserid_broker::{routes, AppState, ConsoleEmailSender, InMemorySessionStore, InMemoryUserStore};
use browserid_core::device::{AccessPresentation, Warrant};
use browserid_core::{KeyPair, PublicKey};

const DOMAIN: &str = "tenant.example";

/// A provider hosting `DOMAIN`, on a real socket: its origin, the domain's
/// public key, and its store.
async fn start_provider() -> (String, PublicKey, Arc<InMemoryUserStore>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    let store = Arc::new(InMemoryUserStore::new());
    let mut state = AppState::new_with_arcs(
        KeyPair::generate(),
        host.clone(),
        store.clone(),
        Arc::new(InMemorySessionStore::new()),
        Arc::new(ConsoleEmailSender::new()),
    );
    state.idp_host = host.clone();
    let keystore = KeystoreKey::from_env_value(&"ab".repeat(32)).unwrap();
    let (public_key, sealed) = keystore.generate_sealed(DOMAIN).unwrap();
    state.tenant_keystore = Some(keystore);
    store.create_tenant(DOMAIN, &public_key, &sealed, None, "admin@example.org").unwrap();
    store.set_tenant_status(DOMAIN, TenantStatus::Active).unwrap();
    let app = routes::create_router(Arc::new(state));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{host}"), PublicKey::parse(&public_key).unwrap(), store)
}

/// What the admin does in the Domains page with the string the service printed.
fn register(store: &InMemoryUserStore, name: &str, printed: &str) {
    let tenant = store.get_tenant(DOMAIN).unwrap().unwrap();
    let (key, config) = printed.split_once('~').unwrap();
    let service = RosterService { key: key.into(), config_key: Some(config.into()), holder: format!("svc.{name}") };
    store.put_roster_service(tenant.id, name, &service, "admin@example.org").unwrap();
}

#[tokio::test]
async fn a_service_enrols_by_its_key_and_presents_as_itself() {
    let (provider, domain_key, store) = start_provider().await;
    let identity = format!("paymaster@{DOMAIN}");
    let audience = "https://record.example";
    let keys = ServiceKeys::generate();

    // Before anyone registered the key: refused, and it can tell why.
    let refused = service::fetch_certs(&provider, &identity, &keys).await.unwrap_err();
    assert!(service::is_not_registered(&refused), "{refused}");

    register(&store, "paymaster", &keys.public().unwrap());
    let certs = service::fetch_certs(&provider, &identity, &keys).await.unwrap();
    assert!(certs.expires_at().unwrap() > chrono::Utc::now().timestamp() + 24 * 3600);

    let mut agent = service::agent(&identity, &keys, &certs).unwrap();
    assert_eq!(agent.email(), identity);
    // No grant yet: nothing to present.
    assert!(agent.assertion_for(audience).await.is_err());
    assert_eq!(agent.add_self_grant(&keys, &certs, audience, &["record:write", "record:read"]).unwrap(), audience);

    let presentation = agent.assertion_for(audience).await.unwrap();
    let verified = AccessPresentation::parse(&presentation)
        .unwrap()
        .verify(audience, |iss| {
            assert_eq!(iss, DOMAIN, "the domain is the issuer, not the provider that hosts it");
            Ok(domain_key.clone())
        })
        .expect("a verifier accepts it under the domain's key");
    assert_eq!(verified.email, identity);
    assert_eq!(verified.holder.as_str(), "svc.paymaster");
    assert_eq!(verified.scopes, vec!["record:write".to_string(), "record:read".to_string()]);
    // It acts as itself: the grant is its own, to itself, and revocable with its cert.
    let warrant = Warrant::parse(presentation.split('~').nth(2).unwrap()).unwrap();
    assert_eq!((warrant.claims().grantor.as_str(), warrant.claims().grantee.as_str()), (identity.as_str(), identity.as_str()));
    assert!(warrant.claims().status.is_some());
    // Another audience has no grant.
    assert!(agent.assertion_for("https://elsewhere.example").await.is_err());

    // Another service's keys get nothing for this name; nor these for another name.
    let others = ServiceKeys::generate();
    assert!(service::is_not_registered(&service::fetch_certs(&provider, &identity, &others).await.unwrap_err()));
    assert!(service::is_not_registered(&service::fetch_certs(&provider, &format!("adjudicator@{DOMAIN}"), &keys).await.unwrap_err()));

    // Asking again renews.
    let again = service::fetch_certs(&provider, &identity, &keys).await.unwrap();
    assert!(again.expires_at().unwrap() >= certs.expires_at().unwrap());

    // Disabled: no more certificates, and what it holds mints no more.
    let tenant = store.get_tenant(DOMAIN).unwrap().unwrap();
    store.set_roster_state(tenant.id, "paymaster", RosterState::Disabled).unwrap();
    assert!(service::is_not_registered(&service::fetch_certs(&provider, &identity, &keys).await.unwrap_err()));
    assert!(agent.mint(None).await.is_err());
}
