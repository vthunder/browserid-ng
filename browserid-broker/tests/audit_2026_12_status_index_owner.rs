//! AUDIT-2026-12: a warrant's status index is the one `prepare` allocated,
//! for the account that approves. Whoever a warrant is recorded for can revoke
//! it, so an index that is not theirs must never be recorded.

mod common;

use std::sync::Arc;

use axum_test::TestServer;
use browserid_broker::store::UserStore;
use browserid_broker::{routes, AppState, InMemorySessionStore, InMemoryUserStore};
use browserid_core::device::{DeviceCert, HolderMatcher, Warrant};
use browserid_core::{KeyPair, StatusRef};
use chrono::Duration;
use common::registry::{api_get, api_login, api_post, ApiSession};
use common::{create_user, get_csrf, MockEmailSender};
use serde_json::{json, Value};

const VICTIM: &str = "victim@example.com";
const MALLORY: &str = "mallory@example.org";
const GRANTEE: &str = "helper@elsewhere.example";
const HOLDER: &str = "svc.helper";
const AUD: &str = "https://shop.example";
const OUR_LIST: &str = "http://localhost:3000/.well-known/browserid-status";

fn server() -> (TestServer, MockEmailSender, Arc<InMemoryUserStore>) {
    let mail = Arc::new(MockEmailSender::new());
    let store = Arc::new(InMemoryUserStore::new());
    let mut state = AppState::new_with_arcs(
        KeyPair::generate(),
        "localhost:3000".to_string(),
        store.clone(),
        Arc::new(InMemorySessionStore::new()),
        mail.clone(),
    );
    state.agent_provisioning_enabled = true;
    let s = TestServer::new(routes::create_router(Arc::new(state))).unwrap();
    (s, MockEmailSender { sent: mail.sent.clone(), notices: mail.notices.clone() }, store)
}

struct Person {
    cookie: String,
    api: ApiSession,
    config: KeyPair,
    config_cert: String,
    device_cert: String,
}

async fn person(s: &TestServer, mail: &MockEmailSender, email: &str) -> Person {
    let cookie = create_user(s, mail, email, "testpassword").await;
    let api = api_login(s, &cookie, "testpassword").await;
    let (device, config) = (KeyPair::generate(), KeyPair::generate());
    let r = s
        .post("/device/issue")
        .add_cookie(cookie::Cookie::new("browserid_session", cookie.clone()))
        .json(&json!({
            "csrf": get_csrf(s, &cookie).await, "email": email,
            "device_pubkey": device.public_key().to_typed(), "config_pubkey": config.public_key().to_typed(),
        }))
        .await;
    assert_eq!(r.status_code(), 200, "{}", r.text());
    let v: Value = r.json();
    Person {
        cookie, api, config,
        config_cert: v["config_cert"].as_str().unwrap().into(),
        device_cert: v["device_cert"].as_str().unwrap().into(),
    }
}

/// Files a request as a service that holds its own credential does.
async fn request(s: &TestServer) -> String {
    let r = s.post("/agent-provision/request").json(&json!({
        "provisioning_pubkey": KeyPair::generate().public_key().to_typed(),
        "grantor": "*", "grantee": GRANTEE, "grantee_holder": HOLDER,
        "grants": [{ "audience": AUD, "scopes": ["read"] }],
    })).await;
    assert_eq!(r.status_code(), 200, "{}", r.text());
    r.json::<Value>()["code"].as_str().unwrap().to_string()
}

async fn prepare(s: &TestServer, p: &Person, email: &str, code: &str) -> StatusRef {
    let r = s.post("/agent-provision/prepare")
        .add_cookie(cookie::Cookie::new("browserid_session", p.cookie.clone()))
        .json(&json!({ "csrf": get_csrf(s, &p.cookie).await, "code": code, "identity_email": email }))
        .await;
    assert_eq!(r.status_code(), 200, "{}", r.text());
    let v: Value = r.json();
    StatusRef { uri: v["status_uri"].as_str().unwrap().into(), idx: v["grants"][0]["status_idx"].as_u64().unwrap() }
}

async fn complete(s: &TestServer, p: &Person, email: &str, code: &str, status: StatusRef) -> (u16, String) {
    let warrant = Warrant::create(
        email, GRANTEE, HolderMatcher::new(HOLDER).unwrap(), AUD, vec!["read".into()],
        Duration::days(90), &p.config, Some(status),
    ).unwrap();
    let r = s.post("/agent-provision/complete")
        .add_cookie(cookie::Cookie::new("browserid_session", p.cookie.clone()))
        .json(&json!({
            "csrf": get_csrf(s, &p.cookie).await, "code": code, "approve": true, "identity_email": email,
            "warrants": [warrant.encoded()], "config_cert": p.config_cert,
        })).await;
    (r.status_code().as_u16(), r.text())
}

/// Presses revoke on every warrant the account has; says how many it had.
async fn revoke_all(s: &TestServer, p: &Person) -> usize {
    let rows: Value = api_get(s, &p.api, "/api/v1/warrants").await.json();
    let rows = rows["warrants"].as_array().unwrap().clone();
    for row in &rows {
        api_post(s, &p.api, "/api/v1/warrants/revoke", json!({ "id": row["id"] })).await;
    }
    rows.len()
}

/// An index on the broker's list that `prepare` did not allocate is refused.
#[tokio::test]
async fn an_account_cannot_revoke_what_another_account_holds() {
    let (s, mail, store) = server();
    let victim = person(&s, &mail, VICTIM).await;
    let mallory = person(&s, &mail, MALLORY).await;
    let theirs = DeviceCert::parse(&victim.device_cert).unwrap().claims().status.clone().unwrap();
    assert_eq!(theirs.uri, OUR_LIST);

    let code = request(&s).await;
    let (status, text) = complete(&s, &mallory, MALLORY, &code, theirs.clone()).await;
    assert_eq!(status, 400, "{text}");
    assert_eq!(revoke_all(&s, &mallory).await, 0);
    assert!(!store.is_status_revoked_idx(theirs.idx).unwrap());
}

/// Nor is one that `prepare` allocated for somebody else, who opened the
/// approval page of a request a stranger filed.
#[tokio::test]
async fn an_index_prepared_for_one_account_is_not_anothers_to_use() {
    let (s, mail, store) = server();
    let victim = person(&s, &mail, VICTIM).await;
    let mallory = person(&s, &mail, MALLORY).await;

    let code = request(&s).await;
    let theirs = prepare(&s, &victim, VICTIM, &code).await;
    let (status, text) = complete(&s, &mallory, MALLORY, &code, theirs.clone()).await;
    assert_eq!(status, 400, "{text}");
    assert_eq!(revoke_all(&s, &mallory).await, 0);
    assert!(!store.is_status_revoked_idx(theirs.idx).unwrap());

    // Prepared again for whoever approves, it goes through, with their own.
    let own = prepare(&s, &mallory, MALLORY, &code).await;
    assert_ne!(own.idx, theirs.idx);
    let (status, text) = complete(&s, &mallory, MALLORY, &code, own.clone()).await;
    assert_eq!(status, 200, "{text}");
    assert_eq!(revoke_all(&s, &mallory).await, 1);
    assert!(store.is_status_revoked_idx(own.idx).unwrap());
    assert!(!store.is_status_revoked_idx(theirs.idx).unwrap());
}

/// A status on a list elsewhere is not delivered to the service that asked.
#[tokio::test]
async fn a_grant_on_a_foreign_list_is_not_delivered() {
    let (s, mail, _) = server();
    let mallory = person(&s, &mail, MALLORY).await;
    let code = request(&s).await;
    let elsewhere = StatusRef { uri: "https://elsewhere.example/status".into(), idx: 1 };
    assert_eq!(complete(&s, &mallory, MALLORY, &code, elsewhere.clone()).await.0, 400);
    prepare(&s, &mallory, MALLORY, &code).await;
    assert_eq!(complete(&s, &mallory, MALLORY, &code, elsewhere).await.0, 400);
}
