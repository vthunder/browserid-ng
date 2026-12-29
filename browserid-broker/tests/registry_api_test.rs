//! Registry API v1 (docs/specs/registry-api-v1.md, bean 0c49): sessions of
//! possession proofs, attach and the guard, and every §5 endpoint under
//! `Authorization: Bearer` + a `Proof` signed by a session member.
//!
//! The full-verification tests run against a REAL listener on an ephemeral
//! port: `verify_access_with_dns` discovers the broker's own key by fetching
//! its `/.well-known/browserid` over HTTP (the localhost dev lane), which an
//! in-process axum_test harness cannot serve.
//!
//! The identity vehicle is a broker-rooted (fallback-issued) email: the
//! broker is both issuer and registry, so the guard's password kind can be
//! exercised end to end.

mod common;

use std::sync::Arc;

use browserid_broker::store::UserStore;
use browserid_broker::{routes, AppState, InMemorySessionStore, InMemoryUserStore};
use browserid_core::device::{AccessRequest, HolderMatcher, Warrant};
use browserid_core::{Assertion, KeyPair};
use chrono::Duration;
use common::MockEmailSender;
use serde_json::{json, Value};

struct Live {
    /// `http://localhost:{port}` — also the broker audience.
    base: String,
    /// `localhost:{port}` — the broker's domain.
    domain: String,
    client: reqwest::Client,
    email_sender: MockEmailSender,
    user_store: Arc<InMemoryUserStore>,
    /// The broker's IdP key, for tests that mint certs the issuer would
    /// (an identity's own issuer re-certifying a device after a takeover).
    idp: KeyPair,
}

/// Every `_browserid` lookup answers as an authenticated denial, off the
/// network (`browserid_dnssec::OFFLINE_DNS_ENV`, read once per process): the
/// test domains (gmail.com, example.com) must read as having no issuer of
/// their own, whatever a resolver would say and whether one can be reached.
fn offline_dns() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| std::env::set_var(browserid_dnssec::OFFLINE_DNS_ENV, "1"));
}

async fn live_broker() -> Live {
    live_broker_with(|_| {}).await
}

/// The same, with the state adjusted before the router is built.
async fn live_broker_with(
    adjust: impl FnOnce(&mut AppState<InMemoryUserStore, InMemorySessionStore, MockEmailSender>),
) -> Live {
    offline_dns();
    assert!(browserid_dnssec::offline_for_tests(), "this test must not reach a resolver");
    let keypair = KeyPair::generate();
    let idp = keypair.clone();
    // 127.0.0.1 (not "localhost") end to end, so the server's own well-known
    // self-discovery and the test client can never split across v4/v6.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let domain = format!("127.0.0.1:{port}");
    let email_sender = Arc::new(MockEmailSender::new());
    let user_store = Arc::new(InMemoryUserStore::new());
    let session_store = Arc::new(InMemorySessionStore::new());
    let mut state = AppState::new_with_arcs(
        keypair,
        domain.clone(),
        user_store.clone(),
        session_store,
        email_sender.clone(),
    );
    state.agent_provisioning_enabled = true;
    adjust(&mut state);
    let app = routes::create_router(Arc::new(state));
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Live {
        base: format!("http://127.0.0.1:{port}"),
        domain,
        client: reqwest::Client::new(),
        email_sender: MockEmailSender { sent: email_sender.sent.clone(), notices: email_sender.notices.clone() },
        user_store,
        idp,
    }
}

fn set_cookie(resp: &reqwest::Response, name: &str) -> String {
    resp.headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|s| s.strip_prefix(&format!("{name}=")).map(|r| r.split(';').next().unwrap()))
        .unwrap_or_else(|| panic!("no {name} cookie set"))
        .to_string()
}

/// Account signup + SMTP dance + device-cert issuance + access-cert mint,
/// then a presentation for the BROKER's own audience carrying `scopes`.
/// Returns (presentation, config_kp, device_cert_jws, config_cert_jws).
async fn broker_presentation(
    l: &Live,
    email: &str,
    scopes: Vec<String>,
) -> (String, KeyPair, String, String) {
    let post = |path: &str, body: Value| l.client.post(format!("{}{path}", l.base)).json(&body);

    // Account with a password → FULL session.
    let r = post("/wsapi/stage_signin_code", json!({"email": email, "pass": "password123"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "stage: {:?}", r.text().await);
    let code = l.email_sender.get_code(email).expect("signup code emailed");
    let r = post("/wsapi/complete_signin_code", json!({"email": email, "token": code}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let r = post("/wsapi/authenticate_user", json!({"email": email, "pass": "password123"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let session = set_cookie(&r, "browserid_session");

    // Device + config certs through the one issuance core (/device/issue;
    // the /auth/device_cert cookie lane retired with bean 2jfh).
    let device_kp = KeyPair::generate();
    let config_kp = KeyPair::generate();
    let r = device_issue(l, &session, email, &device_kp, &config_kp).await;
    assert_eq!(r.status(), 200, "device/issue");
    let certs: Value = r.json().await.unwrap();
    let device_cert = certs["device_cert"].as_str().unwrap().to_string();
    let config_cert = certs["config_cert"].as_str().unwrap().to_string();
    let holder =
        browserid_core::device::DeviceCert::parse(&device_cert).unwrap().holder().clone();

    // Access cert for a fresh key.
    let access_kp = KeyPair::generate();
    let areq = AccessRequest::create(
        &l.domain,
        email,
        holder.clone(),
        &access_kp.public_key(),
        &format!("jti-{}", rand_suffix()),
        &device_kp,
    )
    .unwrap();
    let r = post("/access/mint", json!({"device_cert": device_cert, "access_request": areq.encoded()}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "mint");
    let access_cert =
        r.json::<Value>().await.unwrap()["access_cert"].as_str().unwrap().to_string();

    // Self-signed warrant + assertion for the broker's own audience.
    let warrant = Warrant::create(
        email,
        email,
        HolderMatcher::new(holder.as_str()).unwrap(),
        &l.base,
        scopes,
        Duration::days(90),
        &config_kp,
        None,
    )
    .unwrap();
    let assertion = Assertion::create(&l.base, Duration::minutes(5), &access_kp).unwrap();
    let presentation =
        format!("{}~{}~{}~{}", access_cert, assertion.encoded(), warrant.encoded(), config_cert);
    (presentation, config_kp, device_cert, config_cert)
}

fn rand_suffix() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    format!("{}", SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos())
}

/// Session-authed batch issuance through the /device/issue core: fetch the
/// session's CSRF token, then mint a device + config pair for `email`.
async fn device_issue(
    l: &Live,
    session: &str,
    email: &str,
    device_kp: &KeyPair,
    config_kp: &KeyPair,
) -> reqwest::Response {
    device_issue_on(l, session, email, device_kp, config_kp, None).await
}

async fn device_issue_on(
    l: &Live,
    session: &str,
    email: &str,
    device_kp: &KeyPair,
    config_kp: &KeyPair,
    holder: Option<&str>,
) -> reqwest::Response {
    let ctx: Value = l
        .client
        .get(format!("{}/wsapi/session_context", l.base))
        .header("cookie", format!("browserid_session={session}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let csrf = ctx["csrf_token"].as_str().expect("csrf token").to_string();
    let mut body = json!({
        "csrf": csrf,
        "email": email,
        "device_pubkey": device_kp.public_key().to_typed(),
        "config_pubkey": config_kp.public_key().to_typed(),
    });
    if let Some(h) = holder { body["holder"] = json!(h); }
    l.client
        .post(format!("{}/device/issue", l.base))
        .header("cookie", format!("browserid_session={session}"))
        .json(&body)
        .send()
        .await
        .unwrap()
}



/// registry-api-v1 §5.3 `notice` items (bean 0c49 step 1): an identity
/// leaving the account files one; it lists with the notice shape and no
/// grants, and cannot be answered.
#[tokio::test]
async fn notices_list_in_the_inbox_and_cannot_be_answered() {
    let l = live_broker().await;
    let email = format!("notice-{}@example.com", rand_suffix());
    let (_pres, config_kp, _dc, config_cert) =
        broker_presentation(&l, &email, vec!["login".into(), "registry".into()]).await;
    let (token, _account, login_kp) = login_session(&l, &email, &config_kp, &config_cert).await;

    // A second identity on the account leaves it (the cascade is a pure
    // store operation; the HTTP triggers are the cookie lane + attach).
    let user_id = l.user_store.get_email(&email).unwrap().unwrap().user_id;
    l.user_store.add_email(user_id, "gone@example.com", true).unwrap();
    browserid_broker::membership::detach(l.user_store.as_ref(), user_id, "gone@example.com").unwrap();

    let (status, body, _) = session_call(&l, &login_kp, &token, "GET", "/api/v1/requests", None).await;
    assert_eq!(status, 200, "{body}");
    let items = body["requests"].as_array().unwrap();
    let notice = items.iter().find(|i| i["kind"] == "notice").expect("a notice item");
    assert_eq!(notice["notice"]["identity"], "gone@example.com");
    assert_eq!(notice["notice"]["reason"], "left");
    assert!(notice["notice"]["at"].is_string());
    assert!(notice["code"].is_string());
    assert!(notice["expires_at"].is_string());
    assert!(notice.get("grants").map_or(true, |g| g.as_array().map_or(true, |a| a.is_empty())));
    let code = notice["code"].as_str().unwrap().to_string();

    // Nothing to answer: respond is a 404, claim is a 404.
    let (status, body, _) = session_call(&l, &login_kp, &token, "POST", "/api/v1/requests/respond",
        Some(json!({"code": code, "approve": false}))).await;
    assert_eq!(status, 404, "{body}");
    let (status, body, _) = session_call(&l, &login_kp, &token, "POST", "/api/v1/requests/claim",
        Some(json!({"code": code}))).await;
    assert_eq!(status, 404, "{body}");
}

/// A §4.4 call under a session: `Authorization: Bearer` + `Proof` (with
/// `bh` on POSTs), signed by `kp`.
async fn session_call(
    l: &Live,
    kp: &KeyPair,
    token: &str,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (reqwest::StatusCode, Value, reqwest::header::HeaderMap) {
    let htu = format!("{}{path}", l.base);
    let bytes = body.as_ref().map(|b| b.to_string().into_bytes());
    let proof = browserid_registrar::session::build_proof_now(method, &htu, bytes.as_deref(), kp);
    let req = if method == "GET" { l.client.get(&htu) } else { l.client.post(&htu) };
    let req = req.header("authorization", format!("Bearer {token}")).header("proof", proof);
    let req = match bytes {
        Some(b) => req.header("content-type", "application/json").body(b),
        None => req,
    };
    let r = req.send().await.unwrap();
    let status = r.status();
    let headers = r.headers().clone();
    let body = if status == reqwest::StatusCode::NO_CONTENT { json!(null) } else { r.json().await.unwrap_or(json!(null)) };
    (status, body, headers)
}

/// Issue a fresh device + config pair for `email` with known keys.
async fn issue_keys(l: &Live, email: &str) -> (String, String, KeyPair, KeyPair) {
    issue_keys_on(l, email, None).await
}

/// The same, on a holder of the caller's choosing (within the account's
/// browsers namespace) — a browser that ended up with a sibling holder.
async fn issue_keys_on(l: &Live, email: &str, holder: Option<&str>) -> (String, String, KeyPair, KeyPair) {
    let post = |path: &str, body: Value| l.client.post(format!("{}{path}", l.base)).json(&body);
    let r = post("/wsapi/authenticate_user", json!({"email": email, "pass": "password123"})).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let session = set_cookie(&r, "browserid_session");
    let device_kp = KeyPair::generate();
    let config_kp = KeyPair::generate();
    let r = device_issue_on(l, &session, email, &device_kp, &config_kp, holder).await;
    assert_eq!(r.status(), 200, "device/issue");
    let certs: Value = r.json().await.unwrap();
    (
        certs["device_cert"].as_str().unwrap().to_string(),
        certs["config_cert"].as_str().unwrap().to_string(),
        device_kp,
        config_kp,
    )
}

/// registry-api-v1 §5.1, §5.4–§5.6 over a session (bean 0c49 steps 6–11):
/// allocate → sign → register with the exact ref; list, revoke, a
/// fresh index after revoke; certs with kids; the three fixed namespaces;
/// discovery's `endpoint`.
#[tokio::test]
async fn warrants_certs_holders_and_discovery_over_sessions() {
    let l = live_broker().await;
    let email = "registry-owner@gmail.com";
    let (_pres, config_kp, _dc, config_cert) = broker_presentation(&l, email, vec!["registry".into()]).await;
    let (token, _account, login_kp) = login_session(&l, email, &config_kp, &config_cert).await;
    let holder = browserid_core::device::DeviceCert::parse(&config_cert).unwrap().holder().clone();
    let audience = "https://site.example";

    // Allocate, sign with that ref, register.
    let (status, alloc, _) = session_call(&l, &login_kp, &token, "POST", "/api/v1/warrants/allocate_status",
        Some(json!({"grantee": email, "audience": audience, "scopes": ["login"]}))).await;
    assert_eq!(status, 200, "{alloc}");
    let uri = alloc["uri"].as_str().unwrap().to_string();
    let idx = alloc["idx"].as_u64().unwrap();
    let sign = |status: Option<browserid_core::StatusRef>| {
        Warrant::create(email, email, HolderMatcher::new(holder.as_str()).unwrap(), audience,
            vec!["login".into()], Duration::days(30), &config_kp, status).unwrap().encoded().to_string()
    };
    let (status, body, _) = session_call(&l, &login_kp, &token, "POST", "/api/v1/warrants/register",
        Some(json!({"warrant": sign(None), "config_cert": config_cert}))).await;
    assert_eq!(status, 422, "{body}");
    assert_eq!(body["reason"], "status_ref_missing");
    let wrong = browserid_core::StatusRef { uri: uri.clone(), idx: idx + 1000 };
    let (status, body, _) = session_call(&l, &login_kp, &token, "POST", "/api/v1/warrants/register",
        Some(json!({"warrant": sign(Some(wrong)), "config_cert": config_cert}))).await;
    assert_eq!(status, 422, "{body}");
    assert_eq!(body["reason"], "status_ref_mismatch");
    let right = browserid_core::StatusRef { uri: uri.clone(), idx };
    let (status, body, _) = session_call(&l, &login_kp, &token, "POST", "/api/v1/warrants/register",
        Some(json!({"warrant": sign(Some(right.clone())), "config_cert": config_cert}))).await;
    assert_eq!(status, 200, "{body}");
    let id = body["id"].as_u64().unwrap();

    // List.
    let (status, body, _) = session_call(&l, &login_kp, &token, "GET", "/api/v1/warrants", None).await;
    assert_eq!(status, 200, "{body}");
    let item = body["warrants"].as_array().unwrap().iter().find(|w| w["id"] == id).unwrap();
    assert_eq!(item["grantor"], email);
    assert_eq!(item["grantee"], email);
    assert_eq!(item["status"]["idx"], idx);
    assert_eq!(item["revoked"], false);
    assert_eq!(item["holder"], holder.as_str());
    assert_eq!(item["audience"], audience);

    // Revoke: sticky, listed as revoked, and the next allocation is fresh.
    let (status, _, _) = session_call(&l, &login_kp, &token, "POST", "/api/v1/warrants/revoke", Some(json!({"id": id}))).await;
    assert_eq!(status, 204);
    let (status, _, _) = session_call(&l, &login_kp, &token, "POST", "/api/v1/warrants/revoke", Some(json!({"id": id}))).await;
    assert_eq!(status, 204, "a second revoke is a 204");
    let (_, body, _) = session_call(&l, &login_kp, &token, "GET", "/api/v1/warrants", None).await;
    assert_eq!(body["warrants"].as_array().unwrap().iter().find(|w| w["id"] == id).unwrap()["revoked"], true);
    let (_, alloc2, _) = session_call(&l, &login_kp, &token, "POST", "/api/v1/warrants/allocate_status",
        Some(json!({"grantee": email, "audience": audience, "scopes": ["login"]}))).await;
    assert_ne!(alloc2["idx"].as_u64().unwrap(), idx, "a revoked record's key allocates a fresh index");
    // Registering with the OLD ref is now a mismatch.
    let (status, body, _) = session_call(&l, &login_kp, &token, "POST", "/api/v1/warrants/register",
        Some(json!({"warrant": sign(Some(right)), "config_cert": config_cert}))).await;
    assert_eq!(status, 422, "{body}");
    assert_eq!(body["reason"], "status_ref_mismatch");

    // Holders: the three fixed namespaces.
    let (status, body, _) = session_call(&l, &login_kp, &token, "GET", "/api/v1/holders", None).await;
    assert_eq!(status, 200, "{body}");
    let names: Vec<&str> = body["namespaces"].as_array().unwrap().iter().map(|n| n["name"].as_str().unwrap()).collect();
    for n in ["browsers", "agents", "services"] {
        assert!(names.contains(&n), "{names:?}");
    }

    // Discovery.
    let doc: Value = l.client.get(format!("{}/.well-known/browserid", l.base)).send().await.unwrap().json().await.unwrap();
    assert_eq!(doc["registry"]["endpoint"], format!("{}/api/v1", l.base));

    // Certs: listed with kids; revoking by kid retires it, and the session
    // (bound to the login key, not the cert) carries on.
    let (status, body, _) = session_call(&l, &login_kp, &token, "GET", "/api/v1/certs", None).await;
    assert_eq!(status, 200, "{body}");
    let kid = config_kp.public_key().kid();
    let mine = body["certs"].as_array().unwrap().iter().find(|c| c["kid"] == kid).expect("own cert listed");
    assert_eq!(mine["purpose"], "authorization");
    assert_eq!(mine["revoked"], false);
    let (status, body, _) = session_call(&l, &login_kp, &token, "POST", "/api/v1/certs/revoke", Some(json!({"kid": kid}))).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["revoked"], true, "this registry is the issuer");
    let (status, body, _) = session_call(&l, &login_kp, &token, "GET", "/api/v1/certs", None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["certs"].as_array().unwrap().iter().find(|c| c["kid"] == kid).unwrap()["revoked"], true);
}

/// registry-api-v1 §5.3 over a session: the inbox lists a request an agent
/// raised, `respond` is a signing ceremony (the client-signed warrant must
/// embed exactly the allocated ref), the requester's poll picks it up, a
/// deny is a `{}`, and an unknown code is an owner-scoped 404.
#[tokio::test]
async fn respond_over_sessions_is_a_signing_ceremony() {
    use browserid_core::StatusRef;
    let l = live_broker().await;
    let email = "approver@gmail.com";
    let (_pres, config_kp, _dc, config_cert) =
        broker_presentation(&l, email, vec!["registry".into()]).await;
    let (token, _account, login_kp) = login_session(&l, email, &config_kp, &config_cert).await;
    let respond = |body: Value| session_call(&l, &login_kp, &token, "POST", "/api/v1/requests/respond", Some(body));
    let (device_cert, _cc, device_kp, _ck) = issue_keys(&l, email).await;

    // The device cert raises a consent request for the account's own email,
    // signed by the device key (audit 2026-11 D4).
    let (status, body) = warrant_request(&l, &device_kp, json!({
        "device_cert": device_cert, "identity": email,
        "grants": [ { "audience": "https://rp.example.com", "scopes": ["events:read"] } ],
    })).await;
    assert_eq!(status, 200, "{body}");
    let code = body["code"].as_str().unwrap().to_string();

    let (status, inbox, _) = session_call(&l, &login_kp, &token, "GET", "/api/v1/requests", None).await;
    assert_eq!(status, 200, "{inbox}");
    let req0 = inbox["requests"].as_array().unwrap().iter().find(|r| r["code"] == code.as_str()).expect("listed");
    assert_eq!(req0["grantee"], req0["agent_email"]);
    let holder = req0["holder"].as_str().unwrap().to_string();
    let status_uri = inbox["status_uri"].as_str().unwrap().to_string();
    let idx = req0["grants"][0]["status_idx"].as_u64().unwrap();

    let sign = |status: Option<StatusRef>| Warrant::create(email, email, HolderMatcher::new(&holder).unwrap(),
        "https://rp.example.com", vec!["events:read".into()], Duration::days(30), &config_kp, status).unwrap().encoded().to_string();
    let (status, body, _) = respond(json!({"code": code, "approve": true, "warrants": [sign(None)], "config_cert": config_cert})).await;
    assert_eq!(status, 422, "{body}");
    assert_eq!(body["reason"], "status_ref_missing");
    let signed = sign(Some(StatusRef { uri: status_uri, idx }));
    let (status, body, _) = respond(json!({"code": code, "approve": true, "warrants": [signed.clone()], "config_cert": config_cert})).await;
    assert_eq!(status, 200, "approve: {body}");
    assert_eq!(body, json!({}));

    let poll: Value = l.client.post(format!("{}/warrant/poll", l.base)).json(&json!({ "code": code })).send().await.unwrap().json().await.unwrap();
    assert_eq!(poll["status"], "approved", "{poll}");
    assert!(poll["grants"][0]["warrant"].as_str().unwrap().starts_with(&format!("{signed}~")));

    let (_, body) = warrant_request(&l, &device_kp, json!({ "device_cert": device_cert, "identity": email, "grants": [ { "audience": "https://rp2.example.com" } ] })).await;
    let code2 = body["code"].as_str().unwrap().to_string();
    let (status, body, _) = respond(json!({ "code": code2, "approve": false })).await;
    assert_eq!(status, 200, "deny: {body}");
    assert_eq!(body, json!({}));
    let poll: Value = l.client.post(format!("{}/warrant/poll", l.base)).json(&json!({ "code": code2 })).send().await.unwrap().json().await.unwrap();
    assert_eq!(poll["status"], "denied");
    let (status, body, _) = respond(json!({ "code": "no-such-code", "approve": false })).await;
    assert_eq!(status, 404, "{body}");
}

/// registry-api-v1 §5.5–§5.6 over a session: the holders view, rename with
/// the §7 taxonomy, namespace relabel, honest cert revocation (own list
/// flips the bit; a foreign issuer's cert only retires here), and forget
/// surfacing the issuers it could not revoke at.
#[tokio::test]
async fn holders_and_certs_over_sessions() {
    use browserid_broker::store::DeviceCertRecord;
    let l = live_broker().await;
    let email = "holders-owner@gmail.com";
    let (_pres, config_kp, _dc, config_cert) = broker_presentation(&l, email, vec!["registry".into()]).await;
    let (token, _account, login_kp) = login_session(&l, email, &config_kp, &config_cert).await;
    let call = |method: &'static str, path: &'static str, body: Option<Value>| session_call(&l, &login_kp, &token, method, path, body);
    let my_holder = browserid_core::device::DeviceCert::parse(&config_cert).unwrap().holder().as_str().to_string();

    let (status, view, _) = call("GET", "/api/v1/holders", None).await;
    assert_eq!(status, 200, "{view}");
    let find_holder = |view: &Value| view["namespaces"].as_array().unwrap().iter()
        .flat_map(|n| n["holders"].as_array().unwrap().clone()).find(|h| h["holder_id"] == my_holder.as_str());
    let hv = find_holder(&view).expect("our holder listed");
    assert_eq!(hv["trust"], "trusted");
    assert_eq!(hv["external"], false);

    let (status, _, _) = call("POST", "/api/v1/holders/rename", Some(json!({"holder_id": my_holder, "label": "  My Wallet  "}))).await;
    assert_eq!(status, 204);
    let (_, view, _) = call("GET", "/api/v1/holders", None).await;
    assert_eq!(find_holder(&view).unwrap()["label"], "My Wallet");
    let (status, body, _) = call("POST", "/api/v1/holders/rename", Some(json!({"holder_id": my_holder, "label": ""}))).await;
    assert_eq!(status, 400, "{body}");
    let (status, body, _) = call("POST", "/api/v1/holders/rename", Some(json!({"holder_id": "nope.nope", "label": "x"}))).await;
    assert_eq!(status, 404, "{body}");
    let (status, _, _) = call("POST", "/api/v1/namespaces/rename", Some(json!({"name": "agents", "label": "Bots"}))).await;
    assert_eq!(status, 204);
    let (status, body, _) = call("POST", "/api/v1/namespaces/rename", Some(json!({"name": "nope", "label": "x"}))).await;
    assert_eq!(status, 404, "{body}");

    // Seed a bot holder with an own-list ref and a foreign-issued cert.
    let user_id = l.user_store.get_email(email).unwrap().unwrap().user_id;
    let agents_prefix = l.user_store.get_or_create_namespace(user_id, "agents").unwrap();
    let bot_holder = format!("{agents_prefix}.botbot23");
    let bot_idx = l.user_store.get_or_allocate_status("device", "bot-pubkey").unwrap();
    let now = chrono::Utc::now();
    let mk = |holder: &str, pubkey: &str, iss: &str, uri: Option<String>, idx: Option<u64>| DeviceCertRecord {
        id: 0, user_id, identities: vec![email.to_string()], purpose: "authentication".into(),
        holder: holder.to_string(), pubkey: pubkey.to_string(), iss: iss.to_string(),
        issued_at: now, expires_at: now + Duration::days(90), revoked_at: None, status_uri: uri, status_idx: idx, prov: "smtp".into(), login_key_id: None,
    };
    let bot_id = l.user_store.insert_device_cert(mk(&bot_holder, "bot-pubkey", &l.domain,
        Some(format!("{}/.well-known/browserid-status", l.base)), Some(bot_idx))).unwrap();
    let foreign_holder = format!("{agents_prefix}.forgn234");
    let foreign_id = l.user_store.insert_device_cert(mk(&foreign_holder, "foreign-pubkey", "idp.partner.example",
        Some("https://idp.partner.example/.well-known/browserid-status".into()), Some(987_654))).unwrap();

    let (status, body, _) = call("POST", "/api/v1/certs/revoke", Some(json!({"id": bot_id}))).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["revoked"], true, "own list: the bit is ours to flip");
    assert!(l.user_store.is_status_revoked_idx(bot_idx).unwrap());
    let (status, body, _) = call("POST", "/api/v1/certs/revoke", Some(json!({"id": foreign_id}))).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["revoked"], false, "foreign issuer: not ours to revoke");
    let (status, body, _) = call("POST", "/api/v1/certs/revoke", Some(json!({"id": 999999}))).await;
    assert_eq!(status, 404, "{body}");
    let (_, certs, _) = call("GET", "/api/v1/certs", None).await;
    assert!(certs["certs"].as_array().unwrap().iter().any(|c| c["id"] == bot_id && c["revoked"] == true), "retired rows stay listed: {certs}");

    let (status, body, _) = call("POST", "/api/v1/holders/forget", Some(json!({"holder_id": bot_holder}))).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["unrevocable"], json!([]));
    let (status, body, _) = call("POST", "/api/v1/holders/forget", Some(json!({"holder_id": foreign_holder}))).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["unrevocable"], json!(["idp.partner.example"]));
    let (status, certs, _) = call("GET", "/api/v1/certs", None).await;
    assert_eq!(status, 200, "our own cert never touched: {certs}");
    assert!(!certs["certs"].as_array().unwrap().iter().any(|c| c["holder"] == bot_holder.as_str() || c["holder"] == foreign_holder.as_str()));
}

/// registry-api-v1 §5.1: the support document's `registry` object.
#[tokio::test]
async fn support_document_advertises_the_registry() {
    let ctx = common::create_test_context_customized(|s| s.agent_provisioning_enabled = true);
    let doc: Value = ctx.server.get("/.well-known/browserid").await.json();
    let reg = &doc["registry"];
    assert_eq!(reg["version"], 1);
    assert_eq!(reg["endpoint"], "http://localhost:3000/api/v1");
    assert_eq!(reg["status_list"], "http://localhost:3000/.well-known/browserid-status");
    assert!(reg["browser"]["account"].is_string());
    assert!(reg["browser"]["login"].as_str().unwrap().ends_with("/registry-login"));
    assert_eq!(reg["login_methods"], json!(["login_page", "stored_key"]));
    assert!(reg.get("token_endpoint").is_none());
    assert!(reg.get("guard_kinds").is_none());

    // With the consent surface off, the origin serves no registry key.
    let (server, _mail) = common::create_test_server();
    let doc: Value = server.get("/.well-known/browserid").await.json();
    assert!(doc.get("registry").is_none());
}

// --- §5.2.1 / §4.2 client helpers ------------------------------------------

/// Header proof by `signer` over `body`, one possession proof per cert.
fn proofs_for(htu: &str, certs: &[(&str, &KeyPair)], signer: &KeyPair, body_fn: impl Fn(Vec<Value>) -> Value) -> (Vec<u8>, String) {
    let jti = rand_suffix();
    let now = chrono::Utc::now().timestamp();
    let entries: Vec<Value> = certs
        .iter()
        .map(|(c, k)| json!({ "cert": c, "proof": browserid_registrar::session::build_proof("POST", htu, None, k, now, &jti) }))
        .collect();
    let bytes = body_fn(entries).to_string().into_bytes();
    let header = browserid_registrar::session::build_proof("POST", htu, Some(&bytes), signer, now, &jti);
    (bytes, header)
}

/// `POST /warrant/request` as the agent holding `device_kp`: the `Proof`
/// header the device key signs over the body (audit 2026-11 D4).
async fn warrant_request(l: &Live, device_kp: &KeyPair, body: Value) -> (reqwest::StatusCode, Value) {
    let path = "/warrant/request";
    let htu = format!("{}{path}", l.base);
    let bytes = body.to_string().into_bytes();
    let header = browserid_registrar::session::build_proof_now("POST", &htu, Some(&bytes), device_kp);
    post_proven(l, path, bytes, header, None).await
}

async fn post_proven(l: &Live, path: &str, bytes: Vec<u8>, header: String, bearer: Option<&str>) -> (reqwest::StatusCode, Value) {
    let mut req = l.client.post(format!("{}{path}", l.base)).header("proof", header).header("content-type", "application/json");
    if let Some(t) = bearer { req = req.header("authorization", format!("Bearer {t}")); }
    let r = req.body(bytes).send().await.unwrap();
    let status = r.status();
    (status, r.json().await.unwrap_or(json!(null)))
}

/// The `login_key` argument of `accounts` / `login_page` (§4.2): the key,
/// a label, and its possession proof sharing `jti`.
fn login_key_arg(htu: &str, login_kp: &KeyPair, now: i64, jti: &str) -> Value {
    json!({
        "pubkey": login_kp.public_key().to_typed(),
        "label": "test wallet",
        "proof": browserid_registrar::session::build_proof("POST", htu, None, login_kp, now, jti),
    })
}

/// A session-opening call: certs' possession proofs + the login key's, the
/// header proof by the login key.
fn opening_proofs(htu: &str, certs: &[(&str, &KeyPair)], login_kp: &KeyPair, body_fn: impl Fn(Vec<Value>, Value) -> Value) -> (Vec<u8>, String) {
    let jti = rand_suffix();
    let now = chrono::Utc::now().timestamp();
    let entries: Vec<Value> = certs
        .iter()
        .map(|(c, k)| json!({ "cert": c, "proof": browserid_registrar::session::build_proof("POST", htu, None, k, now, &jti) }))
        .collect();
    let bytes = body_fn(entries, login_key_arg(htu, login_kp, now, &jti)).to_string().into_bytes();
    let header = browserid_registrar::session::build_proof("POST", htu, Some(&bytes), login_kp, now, &jti);
    (bytes, header)
}

/// `POST /api/v1/accounts` (§5.2.1) with the device's login key.
async fn accounts_create(l: &Live, certs: &[(&str, &KeyPair)], login_kp: &KeyPair, identity: &str, confirm: bool) -> (reqwest::StatusCode, Value) {
    let path = "/api/v1/accounts";
    let htu = format!("{}{path}", l.base);
    let (bytes, header) = opening_proofs(&htu, certs, login_kp, |entries, key| {
        let mut b = json!({ "identity": identity, "certs": entries, "login_key": key });
        if confirm { b["confirm_takeover"] = json!(true); }
        b
    });
    post_proven(l, path, bytes, header, None).await
}

/// `POST /api/v1/accounts/lookup` (§5.2.1).
async fn lookup(l: &Live, certs: &[(&str, &KeyPair)], identity: &str) -> (reqwest::StatusCode, Value) {
    let path = "/api/v1/accounts/lookup";
    let htu = format!("{}{path}", l.base);
    let (bytes, header) = proofs_for(&htu, certs, certs[0].1, |entries| json!({ "identity": identity, "certs": entries }));
    post_proven(l, path, bytes, header, None).await
}

/// The broker's login page backend: the account password → one-time token.
async fn login_token(l: &Live, account: &str, password: &str) -> (reqwest::StatusCode, Value) {
    let r = l.client.post(format!("{}/wsapi/registry_login", l.base))
        .json(&json!({ "account": account, "password": password, "return_origin": l.base })).send().await.unwrap();
    let status = r.status();
    (status, r.json().await.unwrap_or(json!(null)))
}

/// `POST /api/v1/login` by `login_page` (§4.2): without a token, the bare
/// ask; with one, the login key comes along and the header proof is by it.
async fn login_page(l: &Live, account: &str, token: Option<&str>, login_kp: Option<&KeyPair>) -> (reqwest::StatusCode, Value) {
    let path = "/api/v1/login";
    let Some(t) = token else {
        let r = l.client.post(format!("{}{path}", l.base)).json(&json!({ "account": account, "method": "login_page" })).send().await.unwrap();
        let status = r.status();
        return (status, r.json().await.unwrap_or(json!(null)));
    };
    let kp = login_kp.expect("a login key comes with the token");
    let htu = format!("{}{path}", l.base);
    let (bytes, header) = opening_proofs(&htu, &[], kp, |_, key| json!({ "account": account, "method": "login_page", "token": t, "login_key": key }));
    post_proven(l, path, bytes, header, None).await
}

/// `POST /api/v1/login` by `stored_key` (§4.2): header + possession proofs
/// by the login key.
async fn login_stored(l: &Live, account: &str, login_kp: &KeyPair) -> (reqwest::StatusCode, Value) {
    let path = "/api/v1/login";
    let htu = format!("{}{path}", l.base);
    let jti = rand_suffix();
    let now = chrono::Utc::now().timestamp();
    let pp = browserid_registrar::session::build_proof("POST", &htu, None, login_kp, now, &jti);
    let bytes = json!({ "account": account, "method": "stored_key", "proof": pp }).to_string().into_bytes();
    let header = browserid_registrar::session::build_proof("POST", &htu, Some(&bytes), login_kp, now, &jti);
    post_proven(l, path, bytes, header, None).await
}

/// `POST /api/v1/account/attach` under a session bound to `login_kp`.
async fn attach_call(l: &Live, login_kp: &KeyPair, token: &str, certs: &[(&str, &KeyPair)], identity: &str, confirm: bool) -> (reqwest::StatusCode, Value) {
    let path = "/api/v1/account/attach";
    let htu = format!("{}{path}", l.base);
    let (bytes, header) = proofs_for(&htu, certs, login_kp, |entries| {
        let mut b = json!({ "identity": identity, "certs": entries });
        if confirm { b["confirm_takeover"] = json!(true); }
        b
    });
    post_proven(l, path, bytes, header, Some(token)).await
}

/// The new-device flow (§1): lookup → login page (password) → login with
/// a fresh login key → attach the config cert. Returns the session token,
/// the account, and the login key every call under it is signed with.
async fn login_session(l: &Live, email: &str, config_kp: &KeyPair, config_cert: &str) -> (String, String, KeyPair) {
    let (status, body) = lookup(l, &[(config_cert, config_kp)], email).await;
    assert_eq!(status, 200, "lookup: {body}");
    let account = body["account"].as_str().unwrap().to_string();
    let login_kp = KeyPair::generate();
    let token = page_login(l, &account, &login_kp).await;
    let (status, body) = attach_call(l, &login_kp, &token, &[(config_cert, config_kp)], email, false).await;
    assert_eq!(status, 200, "attach: {body}");
    (token, account, login_kp)
}

/// A page login for `account` with `login_kp`: the session token.
async fn page_login(l: &Live, account: &str, login_kp: &KeyPair) -> String {
    let (status, body) = login_token(l, account, "password123").await;
    assert_eq!(status, 200, "login token: {body}");
    let (status, body) = login_page(l, account, body["login"].as_str(), Some(login_kp)).await;
    assert_eq!(status, 200, "login: {body}");
    body["token"].as_str().unwrap().to_string()
}

/// registry-api-v1 §4.2–§4.5: the two login methods, the session bound to
/// the key it brought, attach leaving the session alone, revocation of a
/// key (its sessions end, the page restores it), forget logging a device
/// out, and a keyless device.
#[tokio::test]
async fn login_methods_login_certs_and_session_authority() {
    let l = live_broker().await;
    let email = "login-owner@gmail.com";
    let (_pres, config_kp, _dc, config_cert) = broker_presentation(&l, email, vec!["registry".into()]).await;

    // Lookup: the sign-up created the account.
    let (status, body) = lookup(&l, &[(&config_cert, &config_kp)], email).await;
    assert_eq!(status, 200, "{body}");
    let account = body["account"].as_str().unwrap().to_string();
    let (status, _) = lookup(&l, &[(&config_cert, &config_kp)], "nobody@gmail.com").await;
    assert_eq!(status, 422, "a cert not naming the identity");

    // login_page: without a token, the page URL; the page refuses a wrong
    // password and an unknown account alike; a bad token is rejected.
    let (status, body) = login_page(&l, &account, None, None).await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["reason"], "login_required");
    assert!(body["url"].as_str().unwrap().ends_with("/registry-login"));
    let (status, _) = login_token(&l, &account, "nope").await;
    assert_eq!(status, 403);
    let (status, _) = login_token(&l, "no-such-account", "password123").await;
    assert_eq!(status, 403);
    let login_kp = KeyPair::generate();
    let (status, body) = login_page(&l, &account, Some("bogus"), Some(&login_kp)).await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["reason"], "login_rejected");
    let (_, t) = login_token(&l, &account, "password123").await;
    let tok = t["login"].as_str().unwrap().to_string();
    let (status, body) = login_page(&l, &account, Some(&tok), Some(&login_kp)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["account"], account);
    assert_eq!(body["key"]["kid"], login_kp.public_key().kid(), "the session is bound to the key it brought");
    assert_eq!(body["key"]["label"], "test wallet");
    assert_eq!(body["roster"], json!([{ "identity": email, "state": "active" }]));
    let token = body["token"].as_str().unwrap().to_string();
    let (status, body) = login_page(&l, &account, Some(&tok), Some(&login_kp)).await;
    assert_eq!(status, 403, "a token is one-time: {body}");
    assert_eq!(body["reason"], "login_rejected");

    // The session signs with its key and manages the account before any
    // cert is recorded (§4.3); a cert cannot sign for it.
    let alloc = json!({"grantee": email, "audience": "https://rp.example", "scopes": ["login"]});
    let (status, body, _) = session_call(&l, &login_kp, &token, "POST", "/api/v1/warrants/allocate_status", Some(alloc.clone())).await;
    assert_eq!(status, 200, "{body}");
    let (status, body, _) = session_call(&l, &config_kp, &token, "GET", "/api/v1/requests", None).await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(body["error"], "invalid_session");

    // Signing calls are judged by the cert they carry, not the session.
    let (_pres2, stranger_kp, _dc2, stranger_cert) = broker_presentation(&l, "login-stranger@gmail.com", vec!["registry".into()]).await;
    let stranger_holder = browserid_core::device::DeviceCert::parse(&stranger_cert).unwrap().holder().clone();
    let w = Warrant::create(email, email, HolderMatcher::new(stranger_holder.as_str()).unwrap(), "https://rp.example",
        vec!["login".into()], Duration::days(30), &stranger_kp, None).unwrap().encoded().to_string();
    let (status, body, _) = session_call(&l, &login_kp, &token, "POST", "/api/v1/warrants/register",
        Some(json!({"warrant": w, "config_cert": stranger_cert}))).await;
    assert_eq!(status, 422, "{body}");
    assert_eq!(body["reason"], "config_cert_not_recorded", "{body}");

    // attach records certs, leaves the session alone, and gives the key its
    // device's holder.
    let (status, body) = attach_call(&l, &login_kp, &token, &[(&config_cert, &config_kp)], email, false).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["recorded"].as_array().unwrap().len(), 1, "{body}");
    let holder = browserid_core::device::DeviceCert::parse(&config_cert).unwrap().holder().as_str().to_string();
    let (status, body, _) = session_call(&l, &login_kp, &token, "GET", "/api/v1/login-keys", None).await;
    assert_eq!(status, 200, "{body}");
    let mine = body["login_keys"].as_array().unwrap().iter().find(|k| k["kid"] == login_kp.public_key().kid()).unwrap();
    assert_eq!(mine["holder"], holder.as_str());
    assert_eq!(mine["current"], true);
    assert_eq!(mine["revoked"], false);
    let (status, _, _) = session_call(&l, &login_kp, &token, "POST", "/api/v1/login-keys/rename", Some(json!({"id": mine["id"], "label": "  Dan's laptop "}))).await;
    assert_eq!(status, 204);
    let (status, body, _) = session_call(&l, &login_kp, &token, "POST", "/api/v1/login-keys/rename", Some(json!({"id": 999999, "label": "x"}))).await;
    assert_eq!(status, 404, "{body}");
    let (_, body, _) = session_call(&l, &login_kp, &token, "GET", "/api/v1/login-keys", None).await;
    assert_eq!(body["login_keys"].as_array().unwrap().iter().find(|k| k["id"] == mine["id"]).unwrap()["label"], "Dan's laptop");
    // A second pair on a SIBLING holder (a browser that lost its holder
    // cache) attached under the same key is the same device.
    let prefix = holder.split('.').next().unwrap().to_string();
    let sibling = format!("{prefix}.sibling001");
    let (dc_s, cc_s, dkp_s, ckp_s) = issue_keys_on(&l, email, Some(&sibling)).await;
    let (status, body) = attach_call(&l, &login_kp, &token, &[(&dc_s, &dkp_s), (&cc_s, &ckp_s)], email, false).await;
    assert_eq!(status, 200, "{body}");
    let (_, certs, _) = session_call(&l, &login_kp, &token, "GET", "/api/v1/certs", None).await;
    let key_id = mine["id"].as_u64().unwrap();
    for kid in [config_kp.public_key().kid(), ckp_s.public_key().kid()] {
        let c = certs["certs"].as_array().unwrap().iter().find(|c| c["kid"] == kid).unwrap();
        assert_eq!(c["login_key"], key_id, "attached under the key: {c}");
    }
    assert_eq!(certs["certs"].as_array().unwrap().iter().find(|c| c["kid"] == ckp_s.public_key().kid()).unwrap()["holder"], sibling.as_str());

    // stored_key: headless from now on. A stranger's key, or none, is sent
    // to the page — never told whether the account exists.
    let (status, body) = login_stored(&l, &account, &login_kp).await;
    assert_eq!(status, 200, "{body}");
    let stored = body["token"].as_str().unwrap().to_string();
    assert_eq!(body["key"]["kid"], login_kp.public_key().kid());
    let (status, body) = login_stored(&l, &account, &KeyPair::generate()).await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["reason"], "login_required");
    assert!(body["url"].as_str().unwrap().ends_with("/registry-login"));
    let (status, body) = login_stored(&l, "no-such-account", &login_kp).await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["reason"], "login_required");

    // A keyless device (the account page): the same flow with no certs.
    let page_kp = KeyPair::generate();
    let page_token = page_login(&l, &account, &page_kp).await;
    let (status, body, _) = session_call(&l, &page_kp, &page_token, "GET", "/api/v1/login-keys", None).await;
    assert_eq!(status, 200, "{body}");
    let page_key = body["login_keys"].as_array().unwrap().iter().find(|k| k["kid"] == page_kp.public_key().kid()).unwrap();
    assert!(page_key["holder"].is_null(), "no certs, no holder: {page_key}");
    let (status, _) = login_stored(&l, &account, &page_kp).await;
    assert_eq!(status, 200);

    // Revoking a key ends its sessions; the device is sent to the page and
    // may come back with the same key, its record restored.
    let (status, body, _) = session_call(&l, &page_kp, &page_token, "POST", "/api/v1/login-keys/revoke", Some(json!({"kid": login_kp.public_key().kid()}))).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["unrevocable"], json!([]));
    let (status, body, _) = session_call(&l, &login_kp, &stored, "GET", "/api/v1/requests", None).await;
    assert_eq!(status, 401, "{body}");
    // Signing a device out retires every cert attached under its key — both
    // holders — so it can no longer sign in anywhere with them.
    let (_, certs, _) = session_call(&l, &page_kp, &page_token, "GET", "/api/v1/certs", None).await;
    for kid in [config_kp.public_key().kid(), ckp_s.public_key().kid()] {
        let c = certs["certs"].as_array().unwrap().iter().find(|c| c["kid"] == kid).unwrap();
        assert_eq!(c["revoked"], true, "{c}");
        assert!(l.user_store.is_status_revoked_idx(c["status"]["idx"].as_u64().unwrap()).unwrap(), "the bit on our list");
    }
    let (status, _, _) = session_call(&l, &login_kp, &token, "GET", "/api/v1/requests", None).await;
    assert_eq!(status, 401, "every session on the key");
    let (status, body) = login_stored(&l, &account, &login_kp).await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["reason"], "login_required");
    let (_, body, _) = session_call(&l, &page_kp, &page_token, "GET", "/api/v1/login-keys", None).await;
    assert_eq!(body["login_keys"].as_array().unwrap().iter().find(|k| k["kid"] == login_kp.public_key().kid()).unwrap()["revoked"], true);
    let again = page_login(&l, &account, &login_kp).await;
    let (status, body, _) = session_call(&l, &login_kp, &again, "GET", "/api/v1/login-keys", None).await;
    assert_eq!(status, 200, "{body}");
    let mine = body["login_keys"].as_array().unwrap().iter().find(|k| k["kid"] == login_kp.public_key().kid()).unwrap();
    assert_eq!(mine["revoked"], false, "re-enrolled through the page");
    assert_eq!(mine["holder"], holder.as_str(), "holder kept");

    // Forgetting the device revokes its login key with its certs.
    let (status, body, _) = session_call(&l, &page_kp, &page_token, "POST", "/api/v1/holders/forget", Some(json!({"holder_id": holder}))).await;
    assert_eq!(status, 200, "{body}");
    let (status, _, _) = session_call(&l, &login_kp, &again, "GET", "/api/v1/requests", None).await;
    assert_eq!(status, 401, "the device is logged out");
    let (status, body) = login_stored(&l, &account, &login_kp).await;
    assert_eq!(status, 403, "{body}");
    // Revoking the page's own key (no holder) is a plain logout.
    let (status, body, _) = session_call(&l, &page_kp, &page_token, "POST", "/api/v1/login-keys/revoke", Some(json!({"kid": page_kp.public_key().kid()}))).await;
    assert_eq!(status, 200, "{body}");
    let page_token = page_login(&l, &account, &page_kp).await;

    // Ending a session.
    let (status, _, _) = session_call(&l, &page_kp, &page_token, "POST", "/api/v1/session/end", Some(json!({}))).await;
    assert_eq!(status, 204);
    let (status, _, _) = session_call(&l, &page_kp, &page_token, "GET", "/api/v1/requests", None).await;
    assert_eq!(status, 401);
    let (status, _) = login_stored(&l, &account, &page_kp).await;
    assert_eq!(status, 200, "the key survives its session");
}

/// registry-api-v1 §5.2.1, §5.2.4–§5.2.6: creation refuses a held identity
/// until confirmed (takeover into a new account, the old one on hold),
/// attach's cases under a session, detach and delete.
#[tokio::test]
async fn accounts_attach_takeover_detach_and_delete() {
    use browserid_broker::store::UserStore;
    let l = live_broker().await;
    let email = "attach-owner@gmail.com";
    let (_pres, config_kp, _dc, config_cert) = broker_presentation(&l, email, vec!["registry".into()]).await;

    // The sign-up made an account: creating another around the identity is
    // refused until the user confirms a takeover.
    let (status, body) = accounts_create(&l, &[(&config_cert, &config_kp)], &KeyPair::generate(), email, false).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["reason"], "identity_held");

    // The normal new-device path: lookup, log in, attach.
    let (token, account, login_kp) = login_session(&l, email, &config_kp, &config_cert).await;
    let (status, body) = attach_call(&l, &login_kp, &token, &[(&config_cert, &config_kp)], email, false).await;
    assert_eq!(status, 200, "idempotent on pubkey: {body}");
    let (dc2, cc2, dkp2, ckp2) = issue_keys(&l, email).await;
    let (status, body) = attach_call(&l, &login_kp, &token, &[(&dc2, &dkp2), (&cc2, &ckp2)], email, false).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["recorded"].as_array().unwrap().len(), 2, "{body}");
    let (status, certs, _) = session_call(&l, &login_kp, &token, "GET", "/api/v1/certs", None).await;
    assert_eq!(status, 200);
    assert!(certs["certs"].as_array().unwrap().iter().any(|c| c["kid"] == ckp2.public_key().kid()));

    // Takeover: fresh certs and a new device's key create a NEW account
    // around the identity; the old account keeps it on hold and its certs
    // for it die at the issuer.
    let (dc3, cc3, dkp3, ckp3) = issue_keys(&l, email).await;
    let login_kp3 = KeyPair::generate();
    let (status, body) = accounts_create(&l, &[(&dc3, &dkp3), (&cc3, &ckp3)], &login_kp3, email, true).await;
    assert_eq!(status, 200, "{body}");
    let account3 = body["account"].as_str().unwrap().to_string();
    assert_ne!(account3, account);
    assert_eq!(body["key"]["kid"], login_kp3.public_key().kid());
    assert_eq!(body["roster"], json!([{ "identity": email, "state": "active" }]));
    let token3 = body["token"].as_str().unwrap().to_string();
    let old_user = l.user_store.user_for_public_id(&account).unwrap().unwrap();
    assert_eq!(l.user_store.get_suspended_identity(old_user, email).unwrap().unwrap().reason, "taken_over");
    // The old device keeps its login key and session (the account itself is
    // untouched) and sees the identity suspended and its certs revoked.
    let (status, certs, _) = session_call(&l, &login_kp, &token, "GET", "/api/v1/certs", None).await;
    assert_eq!(status, 200, "{certs}");
    assert!(certs["certs"].as_array().unwrap().iter().all(|c| c["revoked"] == true), "revoked by the issuer: {certs}");
    let (_, body) = login_stored(&l, &account, &login_kp).await;
    assert_eq!(body["roster"], json!([{ "identity": email, "state": "suspended" }]), "{body}");
    // The new account's key holds the new device's holder.
    let (_, keys, _) = session_call(&l, &login_kp3, &token3, "GET", "/api/v1/login-keys", None).await;
    let holder3 = browserid_core::device::DeviceCert::parse(&cc3).unwrap().holder().as_str().to_string();
    assert_eq!(keys["login_keys"][0]["holder"], holder3.as_str(), "{keys}");

    // Detach and delete on the new account.
    let new_user = l.user_store.user_for_public_id(&account3).unwrap().unwrap();
    let (status, body, _) = session_call(&l, &login_kp3, &token3, "POST", "/api/v1/account/detach", Some(json!({"identity": email}))).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["reason"], "last_identity");
    l.user_store.add_email(new_user, "second@example.org", true).unwrap();
    let (status, body, _) = session_call(&l, &login_kp3, &token3, "POST", "/api/v1/account/detach", Some(json!({"identity": "second@example.org"}))).await;
    assert_eq!(status, 204, "{body}");
    assert!(l.user_store.get_email("second@example.org").unwrap().is_none());
    let (status, body, _) = session_call(&l, &login_kp3, &token3, "POST", "/api/v1/account/detach", Some(json!({"identity": "stranger@example.org"}))).await;
    assert_eq!(status, 404, "{body}");
    let (status, body, _) = session_call(&l, &login_kp3, &token3, "POST", "/api/v1/account/delete", Some(json!({}))).await;
    assert_eq!(status, 204, "{body}");
    assert!(l.user_store.get_email(email).unwrap().is_none(), "every identity left");
    assert_eq!(l.user_store.get_suspended_identity(new_user, email).unwrap().unwrap().reason, "deleted");
    let (status, _, _) = session_call(&l, &login_kp3, &token3, "GET", "/api/v1/requests", None).await;
    assert_eq!(status, 401);
}

/// registry-api-v1 §5.2.4 (audit 2026-11 W5-14, bean u6f2): restoring a
/// suspended identity that another account now holds is a takeover too —
/// it needs a carried config cert and `confirm_takeover`, else
/// `409 identity_held`; a config cert the issuer never signed is refused
/// by the validity bar before any case is considered.
#[tokio::test]
async fn restoring_a_suspended_identity_held_elsewhere_is_a_takeover() {
    let l = live_broker().await;
    let email = "restore-owner@gmail.com";
    let (_pres, config_kp, _dc, config_cert) = broker_presentation(&l, email, vec!["registry".into()]).await;
    let (token, account, login_kp) = login_session(&l, email, &config_kp, &config_cert).await;

    // Another device takes the identity into a new account: the old
    // account keeps it suspended.
    let (dc2, cc2, dkp2, ckp2) = issue_keys(&l, email).await;
    let (status, body) = accounts_create(&l, &[(&dc2, &dkp2), (&cc2, &ckp2)], &KeyPair::generate(), email, true).await;
    assert_eq!(status, 200, "{body}");
    let old_user = l.user_store.user_for_public_id(&account).unwrap().unwrap();
    assert_eq!(l.user_store.get_suspended_identity(old_user, email).unwrap().unwrap().reason, "taken_over");

    // The old device comes back with fresh issuer-signed certs (the
    // issuer re-certified it; the broker's own mint refuses a suspended
    // identity, so they are minted as the issuer would).
    let fresh = |kp: &KeyPair, purpose: browserid_core::device::Purpose, signer: &KeyPair| {
        browserid_core::device::DeviceCert::create(
            &l.domain, &kp.public_key(), purpose, browserid_core::device::Holder::new("br.back").unwrap(),
            vec![email.to_string()], Duration::days(90), signer, None,
        ).unwrap().encoded().to_string()
    };
    let (akp, ckp) = (KeyPair::generate(), KeyPair::generate());
    let auth = fresh(&akp, browserid_core::device::Purpose::Authentication, &l.idp);
    let config = fresh(&ckp, browserid_core::device::Purpose::Authorization, &l.idp);

    // Without confirm_takeover: refused, the holder keeps it.
    let (status, body) = attach_call(&l, &login_kp, &token, &[(&auth, &akp), (&config, &ckp)], email, false).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["reason"], "identity_held", "{body}");
    assert!(l.user_store.get_suspended_identity(old_user, email).unwrap().is_some(), "still on hold");

    // An auth cert alone, even confirmed: a takeover needs a config cert.
    let (status, body) = attach_call(&l, &login_kp, &token, &[(&auth, &akp)], email, true).await;
    assert_eq!(status, 422, "{body}");
    assert_eq!(body["reason"], "config_required", "{body}");

    // Two certs with different holders are not one device: `holders_differ`
    // (reg §7.1, renamed from `holder_mismatch`; audit 2026-11 W5-15).
    let (okp, ) = (KeyPair::generate(),);
    let other_holder = browserid_core::device::DeviceCert::create(
        &l.domain, &okp.public_key(), browserid_core::device::Purpose::Authorization, browserid_core::device::Holder::new("br.other").unwrap(),
        vec![email.to_string()], Duration::days(90), &l.idp, None,
    ).unwrap().encoded().to_string();
    let (status, body) = attach_call(&l, &login_kp, &token, &[(&auth, &akp), (&other_holder, &okp)], email, true).await;
    assert_eq!(status, 422, "{body}");
    assert_eq!(body["reason"], "holders_differ", "{body}");

    // A config cert the issuer never signed: the validity bar refuses it.
    let rogue = KeyPair::generate();
    let forged = fresh(&ckp, browserid_core::device::Purpose::Authorization, &rogue);
    let (status, body) = attach_call(&l, &login_kp, &token, &[(&forged, &ckp)], email, true).await;
    assert_eq!(status, 422, "{body}");
    assert_eq!(body["reason"], "signature_invalid", "{body}");

    // Confirmed, with a real config cert: the identity transfers back.
    let (status, body) = attach_call(&l, &login_kp, &token, &[(&auth, &akp), (&config, &ckp)], email, true).await;
    assert_eq!(status, 200, "{body}");
    assert!(l.user_store.get_suspended_identity(old_user, email).unwrap().is_none(), "returned");
    assert_eq!(l.user_store.get_email(email).unwrap().unwrap().user_id, old_user);
    let (_, body) = login_stored(&l, &account, &login_kp).await;
    assert_eq!(body["roster"], json!([{ "identity": email, "state": "active" }]), "{body}");
}

/// Bean noqd (registry-api-v1 §4.2): every enrolled key records how it got
/// in — `password` through the page, `proofs` when `accounts` created the
/// account around a proven identity — and the account's authentication
/// policy is readable and editable under a session, within its floors.
#[tokio::test]
async fn login_keys_record_how_they_were_enrolled_and_policy_has_floors() {
    let l = live_broker().await;
    let email = "policy-owner@gmail.com";
    let (_pres, config_kp, _dc, config_cert) = broker_presentation(&l, email, vec!["registry".into()]).await;
    let (token, _account, login_kp) = login_session(&l, email, &config_kp, &config_cert).await;

    // The page enrolled this key with the password.
    let (status, body, _) = session_call(&l, &login_kp, &token, "GET", "/api/v1/login-keys", None).await;
    assert_eq!(status, 200, "{body}");
    let keys = body["login_keys"].as_array().unwrap();
    let mine = keys.iter().find(|k| k["current"] == true).expect("the current key lists");
    assert_eq!(mine["enrolled_by"], "password", "{mine}");
    assert!(mine["enrolled_with"].is_null());

    // A single-identity account: the effective proof count is capped at 1,
    // the password exists, and nothing is stored yet.
    let (status, body, _) = session_call(&l, &login_kp, &token, "GET", "/api/v1/account/policy", None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["effective"]["proofs"], 1);
    assert_eq!(body["effective"]["approval"], true);
    assert_eq!(body["has_password"], true);
    assert_eq!(body["identities"], 1);
    assert_eq!(body["policy"], json!({}));

    // Floors: more proofs than identities is refused; approval off is fine.
    let put = |body: Value, kp: &KeyPair, token: &str| {
        let htu = format!("{}/api/v1/account/policy", l.base);
        let bytes = body.to_string().into_bytes();
        let proof = browserid_registrar::session::build_proof_now("PUT", &htu, Some(&bytes), kp);
        l.client.put(&htu).header("authorization", format!("Bearer {token}")).header("proof", proof)
            .header("content-type", "application/json").body(bytes).send()
    };
    let r = put(json!({ "proofs": 3 }), &login_kp, &token).await.unwrap();
    assert_eq!(r.status(), 400, "{}", r.text().await.unwrap());
    let r = put(json!({ "proofs": 0 }), &login_kp, &token).await.unwrap();
    assert_eq!(r.status(), 400);
    let r = put(json!({ "approval": false, "proofs": 1 }), &login_kp, &token).await.unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    let (status, body, _) = session_call(&l, &login_kp, &token, "GET", "/api/v1/account/policy", None).await;
    assert_eq!(status, 200);
    assert_eq!(body["policy"], json!({ "approval": false, "proofs": 1 }));
    assert_eq!(body["effective"]["approval"], false);
    // Unknown knobs are refused, so a typo cannot silently mean "baseline".
    let r = put(json!({ "nope": 1 }), &login_kp, &token).await.unwrap();
    assert_eq!(r.status(), 400);

    // A key that created its account through `accounts` was enrolled by
    // proofs of that identity (a takeover into a fresh account, since the
    // sign-up already made one).
    let other = "policy-creator@gmail.com";
    let _ = broker_presentation(&l, other, vec!["registry".into()]).await;
    let (dc, cc, dkp, ckp) = issue_keys(&l, other).await;
    let creator_kp = KeyPair::generate();
    let (status, body) = accounts_create(&l, &[(&dc, &dkp), (&cc, &ckp)], &creator_kp, other, true).await;
    assert_eq!(status, 200, "{body}");
    let t2 = body["token"].as_str().unwrap().to_string();
    let (status, body, _) = session_call(&l, &creator_kp, &t2, "GET", "/api/v1/login-keys", None).await;
    assert_eq!(status, 200, "{body}");
    let mine = body["login_keys"].as_array().unwrap().iter().find(|k| k["current"] == true).unwrap().clone();
    assert_eq!(mine["enrolled_by"], "proofs", "{mine}");
    assert_eq!(mine["enrolled_with"], json!([other]));
}

/// Bean puo8 (registry-api-v1 §5.2.8): a new device joins by approval — the
/// page opens an approval, an enrolled device types the code back, the poll
/// hands out a one-time login token, and the key it enrols records
/// `approval` with the approver's kid. Floors: the wrong code, a policy
/// with approval off, and an approval-enrolled device that has proven
/// nothing are all refused.
#[tokio::test]
async fn a_new_device_joins_by_approval_from_an_enrolled_one() {
    let l = live_broker().await;
    let email = "approver@gmail.com";
    let (_pres, config_kp, _dc, config_cert) = broker_presentation(&l, email, vec!["registry".into()]).await;
    let (token, account, login_kp) = login_session(&l, email, &config_kp, &config_cert).await;
    let post_json = |path: &str, body: Value| l.client.post(format!("{}{path}", l.base)).json(&body).send();
    let get_json = |path: String| l.client.get(format!("{}{path}", l.base)).send();

    // The new device's page opens an approval: a code, a handle, an expiry.
    let r = post_json("/api/v1/approvals", json!({ "account": account, "label": "Phone" })).await.unwrap();
    assert_eq!(r.status(), 200);
    let opened: Value = r.json().await.unwrap();
    let id = opened["id"].as_str().unwrap().to_string();
    let code = opened["code"].as_str().unwrap().to_string();
    assert_eq!(code.len(), 7, "{code}");
    // Unknown accounts get a code too (no oracle), and unknown ids poll as pending.
    let r = post_json("/api/v1/approvals", json!({ "account": "no-such-account" })).await.unwrap();
    assert_eq!(r.status(), 200);
    let bogus: Value = get_json("/api/v1/approvals/nope".into()).await.unwrap().json().await.unwrap();
    assert_eq!(bogus["status"], "pending");
    let p: Value = get_json(format!("/api/v1/approvals/{id}")).await.unwrap().json().await.unwrap();
    assert_eq!(p["status"], "pending");

    // The enrolled device sees it listed, without the code.
    let (status, body, _) = session_call(&l, &login_kp, &token, "GET", "/api/v1/approvals", None).await;
    assert_eq!(status, 200, "{body}");
    let listed = &body["approvals"][0];
    assert_eq!(listed["id"], id);
    assert_eq!(listed["label"], "Phone");
    assert!(listed.get("code").is_none(), "{listed}");

    // Wrong code: refused, still pending.
    let (status, body, _) = session_call(&l, &login_kp, &token, "POST", "/api/v1/approvals/approve", Some(json!({ "id": id, "code": "ZZZ-999" }))).await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["reason"], "code_mismatch");
    // Right code, loosely typed.
    let typed = code.to_lowercase().replace('-', "");
    let (status, body, _) = session_call(&l, &login_kp, &token, "POST", "/api/v1/approvals/approve", Some(json!({ "id": id, "code": typed }))).await;
    assert_eq!(status, 200, "{body}");
    // The poll hands the token out once.
    let p: Value = get_json(format!("/api/v1/approvals/{id}")).await.unwrap().json().await.unwrap();
    assert_eq!(p["status"], "approved", "{p}");
    let login = p["login"].as_str().unwrap().to_string();
    let p2: Value = get_json(format!("/api/v1/approvals/{id}")).await.unwrap().json().await.unwrap();
    assert_eq!(p2["status"], "approved");
    assert!(p2.get("login").is_none(), "one-time: {p2}");
    // No longer listed.
    let (_, body, _) = session_call(&l, &login_kp, &token, "GET", "/api/v1/approvals", None).await;
    assert_eq!(body["approvals"].as_array().unwrap().len(), 0);

    // The new device logs in with the token and a fresh key: enrolled by
    // approval, naming the approver.
    let phone_kp = KeyPair::generate();
    let (status, body) = login_page(&l, &account, Some(&login), Some(&phone_kp)).await;
    assert_eq!(status, 200, "{body}");
    let phone_token = body["token"].as_str().unwrap().to_string();
    let (_, keys, _) = session_call(&l, &phone_kp, &phone_token, "GET", "/api/v1/login-keys", None).await;
    let mine = keys["login_keys"].as_array().unwrap().iter().find(|k| k["current"] == true).unwrap().clone();
    assert_eq!(mine["enrolled_by"], "approval", "{mine}");
    assert_eq!(mine["enrolled_with"], login_kp.public_key().kid());

    // Floor: the phone has proven no identity, so it cannot approve others.
    let r = post_json("/api/v1/approvals", json!({ "account": account })).await.unwrap();
    let opened2: Value = r.json().await.unwrap();
    let (id2, code2) = (opened2["id"].as_str().unwrap().to_string(), opened2["code"].as_str().unwrap().to_string());
    let (status, body, _) = session_call(&l, &phone_kp, &phone_token, "POST", "/api/v1/approvals/approve", Some(json!({ "id": id2, "code": code2 }))).await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["reason"], "approver_unproven");
    // Deny from the laptop; the poll says so.
    let (status, _, _) = session_call(&l, &login_kp, &token, "POST", "/api/v1/approvals/deny", Some(json!({ "id": id2 }))).await;
    assert_eq!(status, 200);
    let p: Value = get_json(format!("/api/v1/approvals/{id2}")).await.unwrap().json().await.unwrap();
    assert_eq!(p["status"], "denied");

    // The opener cancels (it finished another way): no longer listed, and
    // approving it afterwards is a miss.
    let opened4: Value = post_json("/api/v1/approvals", json!({ "account": account })).await.unwrap().json().await.unwrap();
    let id4 = opened4["id"].as_str().unwrap().to_string();
    let r = l.client.post(format!("{}/api/v1/approvals/{id4}/cancel", l.base)).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let (_, body, _) = session_call(&l, &login_kp, &token, "GET", "/api/v1/approvals", None).await;
    assert!(body["approvals"].as_array().unwrap().iter().all(|a| a["id"] != id4), "{body}");
    let (status, _, _) = session_call(&l, &login_kp, &token, "POST", "/api/v1/approvals/approve", Some(json!({ "id": id4, "code": opened4["code"] }))).await;
    assert_eq!(status, 404);

    // Policy: approval off → the laptop's approve is refused.
    let htu = format!("{}/api/v1/account/policy", l.base);
    let bytes = json!({ "approval": false }).to_string().into_bytes();
    let proof = browserid_registrar::session::build_proof_now("PUT", &htu, Some(&bytes), &login_kp);
    let r = l.client.put(&htu).header("authorization", format!("Bearer {token}")).header("proof", proof)
        .header("content-type", "application/json").body(bytes).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let opened3: Value = post_json("/api/v1/approvals", json!({ "account": account })).await.unwrap().json().await.unwrap();
    let (id3, code3) = (opened3["id"].as_str().unwrap().to_string(), opened3["code"].as_str().unwrap().to_string());
    let (status, body, _) = session_call(&l, &login_kp, &token, "POST", "/api/v1/approvals/approve", Some(json!({ "id": id3, "code": code3 }))).await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["reason"], "approval_disabled");
}

/// Bean 73ok (fallback-idp-api-v1 §3.3): issuer and registry are one entity
/// here, so (1) the ceremony's issuance hands the wallet a registry login
/// token when what it proved meets the add-a-device rule, and (2) an
/// enrolled login key re-issues broker-vouched certs on `/device/issue`
/// without a ceremony, recorded under the key — subject to the account's
/// mint rule; a bridged identity is refused whatever the key.
#[tokio::test]
async fn a_login_key_reissues_broker_vouched_certs_and_the_ceremony_logs_in() {
    use browserid_broker::store::UserStore;
    let l = live_broker().await;
    let email = "colocated@gmail.com";
    let (_pres, config_kp, _dc, config_cert) = broker_presentation(&l, email, vec!["registry".into()]).await;

    // (1) The cookie form with want_login: a Full session (password) meets
    // the rule; the token enrols a fresh key as `password`.
    let post = |path: &str, body: Value| l.client.post(format!("{}{path}", l.base)).json(&body);
    let r = post("/wsapi/authenticate_user", json!({"email": email, "pass": "password123"})).send().await.unwrap();
    let session = set_cookie(&r, "browserid_session");
    let ctx: Value = l.client.get(format!("{}/wsapi/session_context", l.base)).header("cookie", format!("browserid_session={session}")).send().await.unwrap().json().await.unwrap();
    let dkp = KeyPair::generate();
    let ckp = KeyPair::generate();
    let r = post("/device/issue", json!({
        "csrf": ctx["csrf_token"], "email": email,
        "device_pubkey": dkp.public_key().to_typed(), "config_pubkey": ckp.public_key().to_typed(),
        "want_login": true,
    })).header("cookie", format!("browserid_session={session}")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let issued: Value = r.json().await.unwrap();
    let login = issued["login"].as_str().expect("a login token rides along").to_string();
    let (status, body) = lookup(&l, &[(&config_cert, &config_kp)], email).await;
    assert_eq!(status, 200, "{body}");
    let account = body["account"].as_str().unwrap().to_string();
    let wallet_kp = KeyPair::generate();
    let (status, body) = login_page(&l, &account, Some(&login), Some(&wallet_kp)).await;
    assert_eq!(status, 200, "{body}");
    let token = body["token"].as_str().unwrap().to_string();
    let (_, keys, _) = session_call(&l, &wallet_kp, &token, "GET", "/api/v1/login-keys", None).await;
    let mine = keys["login_keys"].as_array().unwrap().iter().find(|k| k["current"] == true).unwrap().clone();
    assert_eq!(mine["enrolled_by"], "password", "{mine}");

    // (2) The registry-session form: the wallet re-issues on its login key.
    let dkp2 = KeyPair::generate();
    let ckp2 = KeyPair::generate();
    let body = json!({ "email": email, "device_pubkey": dkp2.public_key().to_typed(), "config_pubkey": ckp2.public_key().to_typed() });
    let (status, issued2, _) = session_call(&l, &wallet_kp, &token, "POST", "/device/issue", Some(body.clone())).await;
    assert_eq!(status, 200, "{issued2}");
    assert!(issued2["device_cert"].is_string() && issued2["config_cert"].is_string());
    assert!(issued2.get("login").is_none(), "no token on the key form");
    // Recorded under the key: the registry lists them as this device's.
    let (_, certs, _) = session_call(&l, &wallet_kp, &token, "GET", "/api/v1/certs", None).await;
    let key_id = mine["id"].as_u64().unwrap();
    assert!(certs["certs"].as_array().unwrap().iter().any(|c| c["kid"] == ckp2.public_key().kid() && c["login_key"] == key_id), "{certs}");
    // A wrong body hash / no session is refused before any issuance.
    let r = post("/device/issue", body.clone()).header("authorization", "Bearer nope").header("proof", "x.y.z").send().await.unwrap();
    assert_eq!(r.status(), 403, "{}", r.text().await.unwrap());

    // The mint rule: require two proven identities on the device — the key
    // has proven one (the certs above), so it is refused with a step-up.
    let htu = format!("{}/api/v1/account/policy", l.base);
    let bytes = json!({ "mint_proven": 2 }).to_string().into_bytes();
    let proof = browserid_registrar::session::build_proof_now("PUT", &htu, Some(&bytes), &wallet_kp);
    let r = l.client.put(&htu).header("authorization", format!("Bearer {token}")).header("proof", proof).header("content-type", "application/json").body(bytes).send().await.unwrap();
    assert_eq!(r.status(), 400, "a single-identity account cannot ask for two: {}", r.text().await.unwrap());
    let bytes = json!({ "mint_proven": 1, "mint_proven_identities": ["other@example.com"] }).to_string().into_bytes();
    let proof = browserid_registrar::session::build_proof_now("PUT", &htu, Some(&bytes), &wallet_kp);
    let r = l.client.put(&htu).header("authorization", format!("Bearer {token}")).header("proof", proof).header("content-type", "application/json").body(bytes).send().await.unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    let (status, refused, _) = session_call(&l, &wallet_kp, &token, "POST", "/device/issue", Some(body)).await;
    assert_eq!(status, 401, "step-up when the mint rule is not met: {refused}");

    // A bridged identity never mints on a key: the bridge must run.
    let uid = l.user_store.user_for_public_id(&account).unwrap().unwrap();
    l.user_store.add_email_with_type(uid, "bridged@gmail.com", true, browserid_broker::store::EmailType::Secondary).unwrap();
    l.user_store.set_email_proof("bridged@gmail.com", browserid_broker::store::ProofMethod::Oidc, Some("sub-1")).unwrap();
    let bytes = json!({}).to_string().into_bytes();
    let proof = browserid_registrar::session::build_proof_now("PUT", &htu, Some(&bytes), &wallet_kp);
    l.client.put(&htu).header("authorization", format!("Bearer {token}")).header("proof", proof).header("content-type", "application/json").body(bytes).send().await.unwrap();
    let body = json!({ "email": "bridged@gmail.com", "device_pubkey": KeyPair::generate().public_key().to_typed(), "config_pubkey": KeyPair::generate().public_key().to_typed() });
    let (status, refused, _) = session_call(&l, &wallet_kp, &token, "POST", "/device/issue", Some(body)).await;
    assert_eq!(status, 403, "{refused}");
    assert!(refused["reason"].as_str().unwrap_or("").contains("bridge"), "{refused}");
}

/// A broker-audience presentation for an identity whose pair the caller
/// already holds (the second identity of an account, bean d26p).
async fn presentation_from_pair(l: &Live, email: &str, device_kp: &KeyPair, device_cert: &str, config_kp: &KeyPair, config_cert: &str) -> String {
    let holder = browserid_core::device::DeviceCert::parse(device_cert).unwrap().holder().clone();
    let access_kp = KeyPair::generate();
    let areq = AccessRequest::create(&l.domain, email, holder.clone(), &access_kp.public_key(), &format!("jti-{}", rand_suffix()), device_kp).unwrap();
    let r = l.client.post(format!("{}/access/mint", l.base)).json(&json!({"device_cert": device_cert, "access_request": areq.encoded()})).send().await.unwrap();
    assert_eq!(r.status(), 200, "mint");
    let access_cert = r.json::<Value>().await.unwrap()["access_cert"].as_str().unwrap().to_string();
    let warrant = Warrant::create(email, email, HolderMatcher::new(holder.as_str()).unwrap(), &l.base, vec!["login".into(), "registry".into()], Duration::days(90), config_kp, None).unwrap();
    let assertion = Assertion::create(&l.base, Duration::minutes(5), &access_kp).unwrap();
    format!("{}~{}~{}~{}", access_cert, assertion.encoded(), warrant.encoded(), config_cert)
}

/// Bean d26p: identity proofs as a login method. One valid proof unlocks
/// masked hints for the account's other identities and says how many the
/// rule wants; proofs of enough identities earn the token, which enrols a
/// key as `proofs` naming them. A proof for a stranger's identity, or a
/// presentation for another audience, is refused flat.
#[tokio::test]
async fn identity_proofs_log_a_device_in_after_masked_hints() {
    use browserid_broker::store::{EmailType, UserStore};
    let l = live_broker().await;
    let first = "proofs-one@gmail.com";
    let (p1, config_kp, _dc, config_cert) = broker_presentation(&l, first, vec!["login".into(), "registry".into()]).await;
    let (status, body) = lookup(&l, &[(&config_cert, &config_kp)], first).await;
    assert_eq!(status, 200, "{body}");
    let account = body["account"].as_str().unwrap().to_string();
    let uid = l.user_store.user_for_public_id(&account).unwrap().unwrap();
    // A second identity on the same account, with its own pair.
    let second = "proofs-two@example.org";
    l.user_store.add_email_with_type(uid, second, true, EmailType::Secondary).unwrap();
    let (dc2, cc2, dkp2, ckp2) = issue_keys(&l, second).await;
    let p2 = presentation_from_pair(&l, second, &dkp2, &dc2, &ckp2, &cc2).await;
    let post = |path: &str, mut body: Value| {
        body["return_origin"] = json!(l.base);
        l.client.post(format!("{}{path}", l.base)).json(&body).send()
    };

    // Hints after one proof: the other identity, masked; the rule wants two.
    let r = post("/wsapi/registry_login_hints", json!({ "account": account, "presentations": [p1] })).await.unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    let h: Value = r.json().await.unwrap();
    assert_eq!(h["proven"], json!([first]));
    assert_eq!(h["needed"], 2);
    assert_eq!(h["hints"], json!(["p***@example.org"]));
    // One proof is not enough for the token.
    let r = post("/wsapi/registry_login_proofs", json!({ "account": account, "presentations": [p1] })).await.unwrap();
    assert_eq!(r.status(), 403);
    // No proof, no hints: the account is not even confirmed to exist.
    let r = post("/wsapi/registry_login_hints", json!({ "account": account, "presentations": [] })).await.unwrap();
    assert_eq!(r.status(), 403);
    // A stranger's proof is refused, even alongside a good one.
    let (p_other, _, _, _) = broker_presentation(&l, "stranger@gmail.com", vec!["login".into(), "registry".into()]).await;
    let r = post("/wsapi/registry_login_proofs", json!({ "account": account, "presentations": [p1, p_other] })).await.unwrap();
    assert_eq!(r.status(), 403);
    // Two identities: the token; the key enrols as `proofs` naming both.
    let r = post("/wsapi/registry_login_proofs", json!({ "account": account, "presentations": [p1, p2] })).await.unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    let login = r.json::<Value>().await.unwrap()["login"].as_str().unwrap().to_string();
    let kp = KeyPair::generate();
    let (status, body) = login_page(&l, &account, Some(&login), Some(&kp)).await;
    assert_eq!(status, 200, "{body}");
    let token = body["token"].as_str().unwrap().to_string();
    let (_, keys, _) = session_call(&l, &kp, &token, "GET", "/api/v1/login-keys", None).await;
    let mine = keys["login_keys"].as_array().unwrap().iter().find(|k| k["current"] == true).unwrap().clone();
    assert_eq!(mine["enrolled_by"], "proofs", "{mine}");
    let with = mine["enrolled_with"].as_array().unwrap();
    assert!(with.contains(&json!(first)) && with.contains(&json!(second)), "{with:?}");
}

/// Bean yz4y: a reset on a two-identity account is one ceremony — the
/// mailbox code, then a presentation for the other identity — and only
/// then does it change anything: the new password works, the old one does
/// not, every login key is revoked, and the sessions are gone.
#[tokio::test]
async fn a_reset_waits_for_the_accounts_proof_bar() {
    use browserid_broker::store::{EmailType, UserStore};
    let l = live_broker().await;
    let first = "reset-one@gmail.com";
    let (_p1, config_kp, _dc, config_cert) = broker_presentation(&l, first, vec!["login".into(), "registry".into()]).await;
    let (token, account, login_kp) = login_session(&l, first, &config_kp, &config_cert).await;
    let uid = l.user_store.user_for_public_id(&account).unwrap().unwrap();
    let second = "reset-two@example.org";
    l.user_store.add_email_with_type(uid, second, true, EmailType::Secondary).unwrap();
    let (dc2, cc2, dkp2, ckp2) = issue_keys(&l, second).await;
    let p2 = presentation_from_pair(&l, second, &dkp2, &dc2, &ckp2, &cc2).await;
    let post = |path: &str, body: Value| l.client.post(format!("{}{path}", l.base)).json(&body).send();

    let r = post("/wsapi/stage_signin_code", json!({ "email": first, "pass": "new-password-9" })).await.unwrap();
    assert_eq!(r.status(), 200);
    let code = l.email_sender.get_code(first).expect("code emailed");
    let r = post("/wsapi/complete_signin_code", json!({ "email": first, "token": code })).await.unwrap();
    assert_eq!(r.status(), 200);
    let body: Value = r.json().await.unwrap();
    let id = body["recovery"]["id"].as_str().expect("recovery pending").to_string();
    assert_eq!(body["recovery"]["hints"], json!(["r***@example.org"]));
    // Old password still works: nothing changed.
    let r = post("/wsapi/authenticate_user", json!({ "email": first, "pass": "password123" })).await.unwrap();
    assert_eq!(r.status(), 200, "nothing changed yet");
    // The second identity's proof completes the ceremony.
    let r = post("/wsapi/recovery_proofs", json!({ "id": id, "presentations": [p2] })).await.unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    let done: Value = r.json().await.unwrap();
    assert_eq!(done["reset"], true, "{done}");
    // Effects: the new password, not the old; login keys revoked; the
    // session on the old key is dead.
    let r = post("/wsapi/authenticate_user", json!({ "email": first, "pass": "password123" })).await.unwrap();
    assert_ne!(r.status(), 200, "old password");
    let r = post("/wsapi/authenticate_user", json!({ "email": first, "pass": "new-password-9" })).await.unwrap();
    assert_eq!(r.status(), 200, "new password");
    let (status, _, _) = session_call(&l, &login_kp, &token, "GET", "/api/v1/login-keys", None).await;
    assert_eq!(status, 401, "the old session died with its key");
    let (_, body) = login_stored(&l, &account, &login_kp).await;
    assert_eq!(body["reason"], "login_required", "the key is revoked: {body}");
    assert!(l.user_store.list_login_certs(uid).unwrap().iter().all(|k| k.revoked_at.is_some()));
    // The attempt is spent.
    let r = post("/wsapi/recovery_proofs", json!({ "id": id, "presentations": [] })).await.unwrap();
    assert_ne!(r.status(), 200);
}

/// registry-api-v1 §5.2.4 `derived_from` and the §4.5 roster: attach
/// records which of the account's identities another one rides on; the
/// roster tells the account's own sessions, and lists agent identities
/// marked as such. A parent that is not this account's is a stranger's.
#[tokio::test]
async fn attach_records_what_an_identity_rides_on_and_the_roster_says_so() {
    use browserid_broker::store::{EmailType, UserStore};
    let l = live_broker().await;
    let first = "rides-one@gmail.com";
    let (_pres, config_kp, _dc, config_cert) = broker_presentation(&l, first, vec!["login".into(), "registry".into()]).await;
    let (token, account, login_kp) = login_session(&l, first, &config_kp, &config_cert).await;
    let uid = l.user_store.user_for_public_id(&account).unwrap().unwrap();
    let second = "rides-two@example.org";
    l.user_store.add_email_with_type(uid, second, true, EmailType::Secondary).unwrap();
    let (dc2, cc2, dkp2, ckp2) = issue_keys(&l, second).await;

    let path = "/api/v1/account/attach";
    let htu = format!("{}{path}", l.base);
    let certs: [(&str, &KeyPair); 2] = [(&dc2, &dkp2), (&cc2, &ckp2)];
    let mut results = Vec::new();
    for parent in ["nobody@example.org", second, first] {
        let (bytes, header) = proofs_for(&htu, &certs, &login_kp, |entries| {
            json!({ "identity": second, "certs": entries, "derived_from": parent })
        });
        results.push(post_proven(&l, path, bytes, header, Some(&token)).await);
    }
    assert_eq!(results[0].0, 404, "a stranger's identity: {}", results[0].1);
    assert_eq!(results[1].0, 400, "derived from itself: {}", results[1].1);
    assert_eq!(results[2].0, 200, "{}", results[2].1);
    assert_eq!(l.user_store.get_email(second).unwrap().unwrap().parent_email.as_deref(), Some(first));

    // An agent identity of the account, riding on the first address.
    let agent = "rides-one+bot@gmail.com";
    l.user_store.add_email_with_type(uid, agent, true, EmailType::Agent).unwrap();
    l.user_store.set_parent_email(agent, Some(first)).unwrap();

    let (status, body) = login_stored(&l, &account, &login_kp).await;
    assert_eq!(status, 200, "{body}");
    let roster = body["roster"].as_array().unwrap();
    let row = |id: &str| roster.iter().find(|r| r["identity"] == id).unwrap_or_else(|| panic!("{id} missing: {body}")).clone();
    assert_eq!(row(first), json!({ "identity": first, "state": "active" }));
    assert_eq!(row(second), json!({ "identity": second, "state": "active", "derived_from": first }));
    assert_eq!(row(agent), json!({ "identity": agent, "state": "active", "agent": true, "derived_from": first }));
    assert_eq!(roster.len(), 3, "{body}");
}

// --- §5.7 managed agents ---------------------------------------------------

/// An owner with a session and a manager with an auth cert, on one broker.
struct Managed {
    owner: String,
    token: String,
    login_kp: KeyPair,
    config_kp: KeyPair,
    config_cert: String,
    manager: String,
    mgr_cert: String,
    mgr_kp: KeyPair,
    mgr_holder: String,
}

async fn managed_setup(l: &Live, tag: &str) -> Managed {
    let owner = format!("agents-owner-{tag}@gmail.com");
    let manager = format!("agents-manager-{tag}@gmail.com");
    let (_p, config_kp, _dc, config_cert) = broker_presentation(l, &owner, vec!["registry".into()]).await;
    let (token, _account, login_kp) = login_session(l, &owner, &config_kp, &config_cert).await;
    broker_presentation(l, &manager, vec!["registry".into()]).await;
    let (mgr_cert, _mgr_config_cert, mgr_kp, _mgr_config_kp) = issue_keys(l, &manager).await;
    let mgr_holder = browserid_core::device::DeviceCert::parse(&mgr_cert).unwrap().holder().as_str().to_string();
    Managed { owner, token, login_kp, config_kp, config_cert, manager, mgr_cert, mgr_kp, mgr_holder }
}

/// Allocate a ref, sign a grant from the owner to the manager, register it.
/// Returns (warrant JWS, record id, its status ref).
async fn manager_grant(l: &Live, m: &Managed, audience: &str, scopes: &[&str]) -> (String, u64, browserid_core::StatusRef) {
    let (status, alloc, _) = session_call(l, &m.login_kp, &m.token, "POST", "/api/v1/warrants/allocate_status",
        Some(json!({"grantee": m.manager, "audience": audience, "scopes": scopes}))).await;
    assert_eq!(status, 200, "{alloc}");
    let st = browserid_core::StatusRef { uri: alloc["uri"].as_str().unwrap().into(), idx: alloc["idx"].as_u64().unwrap() };
    let warrant = Warrant::create(&m.owner, &m.manager, HolderMatcher::new(m.mgr_holder.as_str()).unwrap(), audience,
        scopes.iter().map(|s| s.to_string()).collect(), Duration::days(30), &m.config_kp, Some(st.clone())).unwrap().encoded().to_string();
    let (status, body, _) = session_call(l, &m.login_kp, &m.token, "POST", "/api/v1/warrants/register",
        Some(json!({"warrant": warrant, "config_cert": m.config_cert}))).await;
    assert_eq!(status, 200, "{body}");
    (warrant, body["id"].as_u64().unwrap(), st)
}

/// A manager-lane call (§5.7): no session, the `Proof` header by `kp`.
async fn manager_call(l: &Live, path: &str, kp: &KeyPair, body: Value) -> (reqwest::StatusCode, Value) {
    let bytes = body.to_string().into_bytes();
    let header = browserid_registrar::session::build_proof_now("POST", &format!("{}{path}", l.base), Some(&bytes), kp);
    post_proven(l, path, bytes, header, None).await
}

async fn register_agent(l: &Live, m: &Managed, warrant: &str, agent: &str) -> (reqwest::StatusCode, Value) {
    manager_call(l, "/api/v1/agents/register", &m.mgr_kp, json!({"device_cert": m.mgr_cert, "warrant": warrant, "agent": agent})).await
}

/// As [`register_agent`], for an agent the owner connects again.
async fn register_again(l: &Live, m: &Managed, warrant: &str, agent: &str) -> (reqwest::StatusCode, Value) {
    manager_call(l, "/api/v1/agents/register", &m.mgr_kp, json!({"device_cert": m.mgr_cert, "warrant": warrant, "agent": agent, "renew": true})).await
}

async fn status_list_at(l: &Live, path: &str) -> browserid_core::StatusListToken {
    let text = l.client.get(format!("{}{path}", l.base)).send().await.unwrap().text().await.unwrap();
    browserid_core::StatusListToken::parse(text.trim()).unwrap()
}

async fn warrant_rows(l: &Live, m: &Managed) -> Vec<Value> {
    let (status, body, _) = session_call(l, &m.login_kp, &m.token, "GET", "/api/v1/warrants", None).await;
    assert_eq!(status, 200, "{body}");
    body["warrants"].as_array().unwrap().clone()
}

fn row(rows: &[Value], id: u64) -> Value {
    rows.iter().find(|w| w["id"] == id).unwrap_or_else(|| panic!("row {id} missing: {rows:?}")).clone()
}

/// registry-api-v1 §5.7 end to end: a manager registers an agent under its
/// grant and gets a registration signed as the status list is; registering
/// again returns the same one; the owner sees the agent on every row for
/// that manager; a re-issued grant keeps the registration; revoking a grant
/// leaves its agents listed; the owner's revoke and the manager's retire set
/// the bit for good.
#[tokio::test]
async fn managed_agents_register_list_revoke_and_retire() {
    use browserid_core::chain::AgentRegistration;
    let l = live_broker().await;
    let m = managed_setup(&l, "flow").await;
    let own_list = format!("{}/.well-known/browserid-status", l.base);
    let list_keys = browserid_core::IssuerKeys::single(l.idp.public_key()).unwrap();

    let (g1, g1_id, g1_st) = manager_grant(&l, &m, "https://one.example", &["post", "manage:agents"]).await;
    let (_plain, plain_id, _) = manager_grant(&l, &m, "https://plain.example", &["post"]).await;

    // A manager's row carries `agents`, present when empty; another row does not.
    let rows = warrant_rows(&l, &m).await;
    assert_eq!(row(&rows, g1_id)["agents"], json!([]));
    assert!(row(&rows, plain_id).get("agents").is_none());

    // Register: the registration names the three, has its own bit on the
    // grant's list, and verifies under the keys that verify that list.
    let agent = "worker-1@example.com";
    let (status, body) = register_agent(&l, &m, &g1, agent).await;
    assert_eq!(status, 200, "{body}");
    let jws = body["registration"].as_str().unwrap().to_string();
    assert_eq!(body.as_object().unwrap().len(), 1, "{body}");
    let reg = AgentRegistration::parse(&jws).unwrap();
    let c = reg.claims().clone();
    assert_eq!((c.grantor.as_str(), c.manager.as_str(), c.grantee.as_str()), (m.owner.as_str(), m.manager.as_str(), agent));
    assert_eq!(c.iss, "127.0.0.1");
    assert_eq!(c.status.uri, own_list);
    assert_eq!(c.status.uri, g1_st.uri);
    assert_ne!(c.status.idx, g1_st.idx, "the agent has a bit of its own");
    let list = status_list_at(&l, "/.well-known/browserid-status").await;
    list.verify_issuer(&list_keys, &own_list).unwrap();
    reg.verify_issuer(&list_keys, &own_list).unwrap();
    assert!(reg.verify(&KeyPair::generate().public_key(), &own_list).is_err());
    assert!(!list.is_revoked(c.status.idx));

    // Idempotent: the same registration, byte for byte.
    let (status, body) = register_agent(&l, &m, &g1, agent).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["registration"], jws);

    // The list shape.
    let rows = warrant_rows(&l, &m).await;
    let agents = row(&rows, g1_id)["agents"].as_array().unwrap().clone();
    assert_eq!(agents.len(), 1);
    let a = agents[0].as_object().unwrap();
    let mut keys: Vec<&str> = a.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["agent", "id", "registered_at", "revoked", "status"]);
    assert_eq!(a["agent"], agent);
    assert_eq!(a["revoked"], false);
    assert_eq!(a["status"], json!({"uri": own_list, "idx": c.status.idx}));
    assert!(chrono::DateTime::parse_from_rfc3339(a["registered_at"].as_str().unwrap()).is_ok());
    let agent_id = a["id"].as_u64().unwrap();

    // A second grant to the same manager, at another audience: its row
    // carries the same list, and the registration is the same one under it.
    let (g2, g2_id, _) = manager_grant(&l, &m, "https://two.example", &["read", "manage:agents"]).await;
    let rows = warrant_rows(&l, &m).await;
    assert_eq!(row(&rows, g2_id)["agents"], row(&rows, g1_id)["agents"]);
    let (status, body) = register_agent(&l, &m, &g2, agent).await;
    assert_eq!((status.as_u16(), &body["registration"]), (200, &json!(jws)), "{body}");

    // Revoking a manager grant keeps its registrations, listed on the
    // revoked row; the agent's own bit is untouched. The grant no longer
    // registers anything.
    let (status, _, _) = session_call(&l, &m.login_kp, &m.token, "POST", "/api/v1/warrants/revoke", Some(json!({"id": g2_id}))).await;
    assert_eq!(status, 204);
    let rows = warrant_rows(&l, &m).await;
    let revoked_row = row(&rows, g2_id);
    assert_eq!(revoked_row["revoked"], true);
    assert_eq!(revoked_row["agents"][0]["id"], agent_id);
    assert_eq!(revoked_row["agents"][0]["revoked"], false);
    let (status, body) = register_agent(&l, &m, &g2, "worker-late@example.com").await;
    assert_eq!((status.as_u16(), body["error"].as_str(), body["reason"].as_str()), (422, Some("invalid_warrant"), Some("grant_not_live")), "{body}");

    // A re-issued grant (revoked, then signed again on a fresh index): the
    // existing registration is valid under it and listed on it.
    let (status, _, _) = session_call(&l, &m.login_kp, &m.token, "POST", "/api/v1/warrants/revoke", Some(json!({"id": g1_id}))).await;
    assert_eq!(status, 204);
    let (g1b, g1b_id, g1b_st) = manager_grant(&l, &m, "https://one.example", &["post", "manage:agents"]).await;
    assert_ne!(g1b_st.idx, g1_st.idx, "a new warrant index");
    let (status, body) = register_agent(&l, &m, &g1b, agent).await;
    assert_eq!((status.as_u16(), &body["registration"]), (200, &json!(jws)), "{body}");
    let rows = warrant_rows(&l, &m).await;
    assert_eq!(row(&rows, g1b_id)["revoked"], false);
    assert_eq!(row(&rows, g1b_id)["agents"][0]["id"], agent_id);
    assert_eq!(row(&rows, g1b_id)["agents"][0]["status"]["idx"], c.status.idx);
    assert!(!status_list_at(&l, "/.well-known/browserid-status").await.is_revoked(c.status.idx));

    // Only the owner revokes: another account's session sees no such agent.
    let (_mgr_dc, mgr_cc, _mgr_dkp, mgr_ckp) = issue_keys(&l, &m.manager).await;
    let (mgr_token, _, mgr_login_kp) = login_session(&l, &m.manager, &mgr_ckp, &mgr_cc).await;
    let (status, body, _) = session_call(&l, &mgr_login_kp, &mgr_token, "POST", "/api/v1/agents/revoke", Some(json!({"id": agent_id}))).await;
    assert_eq!(status, 404, "{body}");
    let (status, body, _) = session_call(&l, &m.login_kp, &m.token, "POST", "/api/v1/agents/revoke", Some(json!({"id": 999_999}))).await;
    assert_eq!(status, 404, "{body}");
    let (status, body, _) = session_call(&l, &m.login_kp, &m.token, "POST", "/api/v1/agents/revoke", Some(json!({"id": agent_id, "extra": 1}))).await;
    assert_eq!(status, 400, "{body}");
    assert!(!status_list_at(&l, "/.well-known/browserid-status").await.is_revoked(c.status.idx));

    // The owner's revoke sets the bit; sticky; the served list shows it; the
    // key is not registered again, under any grant.
    for _ in 0..2 {
        let (status, body, _) = session_call(&l, &m.login_kp, &m.token, "POST", "/api/v1/agents/revoke", Some(json!({"id": agent_id}))).await;
        assert_eq!(status, 204, "{body}");
    }
    let list = status_list_at(&l, "/.well-known/browserid-status").await;
    list.verify_issuer(&list_keys, &own_list).unwrap();
    assert!(list.is_revoked(c.status.idx));
    assert!(!list.is_revoked(g1b_st.idx), "the grant itself is untouched");
    let rows = warrant_rows(&l, &m).await;
    assert_eq!(row(&rows, g1b_id)["agents"][0]["revoked"], true);
    assert_eq!(row(&rows, g1b_id)["revoked"], false);
    // A manager that only asks is told, and nothing is registered: the
    // owner's cut-off stands.
    let (status, body) = register_agent(&l, &m, &g1b, agent).await;
    assert_eq!((status.as_u16(), body["error"].as_str(), body["reason"].as_str()), (409, Some("conflict"), Some("agent_revoked")), "{body}");
    assert_eq!(row(&warrant_rows(&l, &m).await, g1b_id)["agents"][0]["revoked"], true);
    // Registered again, the agent gets a new registration on a new index:
    // the revoked one stays revoked, and the owner's list shows it live.
    let (status, body) = register_again(&l, &m, &g1b, agent).await;
    assert_eq!(status, 200, "{body}");
    let again = AgentRegistration::parse(body["registration"].as_str().unwrap()).unwrap();
    assert_ne!(again.claims().status.idx, c.status.idx);
    let list = status_list_at(&l, "/.well-known/browserid-status").await;
    assert!(list.is_revoked(c.status.idx) && !list.is_revoked(again.claims().status.idx));
    assert_eq!(row(&warrant_rows(&l, &m).await, g1b_id)["agents"][0]["revoked"], false);
    // Asked to renew a live one, it answers with that one.
    let (status, body) = register_again(&l, &m, &g1b, agent).await;
    assert_eq!((status.as_u16(), body["registration"].as_str()), (200, Some(again.encoded())), "{body}");
    // The owner cuts it off once more, as the rest of this test expects.
    let (status, body, _) = session_call(&l, &m.login_kp, &m.token, "POST", "/api/v1/agents/revoke", Some(json!({"id": agent_id}))).await;
    assert_eq!(status, 204, "{body}");
    assert!(status_list_at(&l, "/.well-known/browserid-status").await.is_revoked(again.claims().status.idx));

    // Retire, the manager's own lever: refused for a cert that does not
    // name the manager, 404 for an unknown key, then sticky.
    let agent2 = "worker-2@example.com";
    let (status, body) = register_agent(&l, &m, &g1b, agent2).await;
    assert_eq!(status, 200, "{body}");
    let reg2 = AgentRegistration::parse(body["registration"].as_str().unwrap()).unwrap();
    assert_ne!(reg2.claims().status.idx, c.status.idx);
    let (owner_dc, _occ, owner_dkp, _ockp) = issue_keys(&l, &m.owner).await;
    let retire = |agent: &str| json!({"grantor": m.owner, "manager": m.manager, "agent": agent});
    let mut body = retire(agent2);
    body["device_cert"] = json!(owner_dc);
    let (status, body) = manager_call(&l, "/api/v1/agents/retire", &owner_dkp, body).await;
    assert_eq!((status.as_u16(), body["error"].as_str(), body["reason"].as_str()), (403, Some("forbidden"), Some("not_manager")), "{body}");
    let mut body = retire("nobody@example.com");
    body["device_cert"] = json!(m.mgr_cert);
    let (status, body) = manager_call(&l, "/api/v1/agents/retire", &m.mgr_kp, body).await;
    assert_eq!(status, 404, "{body}");
    assert!(!status_list_at(&l, "/.well-known/browserid-status").await.is_revoked(reg2.claims().status.idx));
    for _ in 0..2 {
        let mut body = retire(agent2);
        body["device_cert"] = json!(m.mgr_cert);
        let (status, body) = manager_call(&l, "/api/v1/agents/retire", &m.mgr_kp, body).await;
        assert_eq!(status, 204, "{body}");
    }
    assert!(status_list_at(&l, "/.well-known/browserid-status").await.is_revoked(reg2.claims().status.idx));
    let rows = warrant_rows(&l, &m).await;
    let listed: Vec<(String, bool)> = row(&rows, g1b_id)["agents"].as_array().unwrap().iter()
        .map(|a| (a["agent"].as_str().unwrap().to_string(), a["revoked"].as_bool().unwrap())).collect();
    assert_eq!(listed, vec![(agent.to_string(), true), (agent2.to_string(), true)]);
}

/// registry-api-v1 §5.7 / §7.1: every refusal of `agents/register`, in the
/// spec's check order, and the signing surfaces' rules for the marker.
#[tokio::test]
async fn managed_agents_register_refusals() {
    use browserid_broker::store::{AgentRegistration as StoredRegistration, WarrantRecord};
    use browserid_core::device::Binding;
    use browserid_core::ScopeEntry;
    let l = live_broker().await;
    let m = managed_setup(&l, "refuse").await;
    let (grant, grant_id, _) = manager_grant(&l, &m, "https://one.example", &["post", "manage:agents"]).await;
    let agent = "worker-1@example.com";
    let expect = |got: (reqwest::StatusCode, Value), status: u16, error: &str, reason: Option<&str>| {
        assert_eq!((got.0.as_u16(), got.1["error"].as_str(), got.1["reason"].as_str()), (status, Some(error), reason), "{}", got.1);
    };
    let body = |cert: &str, warrant: &str, agent: &str| json!({"device_cert": cert, "warrant": warrant, "agent": agent});
    let path = "/api/v1/agents/register";

    // The lane: a proof, by the carried cert's key, over this body.
    let bytes = body(&m.mgr_cert, &grant, agent).to_string().into_bytes();
    let r = l.client.post(format!("{}{path}", l.base)).header("content-type", "application/json").body(bytes.clone()).send().await.unwrap();
    assert_eq!(r.status(), 401, "no Proof header");
    expect(manager_call(&l, path, &KeyPair::generate(), body(&m.mgr_cert, &grant, agent)).await, 401, "invalid_proof", None);
    let stale = browserid_registrar::session::build_proof_now("POST", &format!("{}{path}", l.base), Some(b"{}"), &m.mgr_kp);
    expect(post_proven(&l, path, bytes, stale, None).await, 401, "invalid_proof", None);
    expect(manager_call(&l, path, &m.mgr_kp, json!({"device_cert": m.mgr_cert, "warrant": grant, "agent": agent, "extra": true})).await, 400, "invalid_request", None);

    // The cert: the validity bar, and `purpose: authentication`.
    expect(manager_call(&l, path, &m.mgr_kp, body("not-a-cert", &grant, agent)).await, 422, "invalid_cert", Some("cert_malformed"));
    let (_mdc, mgr_config_cert, _mdkp, mgr_config_kp) = issue_keys(&l, &m.manager).await;
    expect(manager_call(&l, path, &mgr_config_kp, body(&mgr_config_cert, &grant, agent)).await, 422, "invalid_cert", Some("wrong_purpose"));

    // The warrant is one the registry holds.
    let unheld = Warrant::create(&m.owner, &m.manager, HolderMatcher::new(m.mgr_holder.as_str()).unwrap(), "https://one.example",
        vec!["post".into(), "manage:agents".into()], Duration::days(30), &m.config_kp,
        Some(browserid_core::StatusRef { uri: format!("{}/.well-known/browserid-status", l.base), idx: 999_999 })).unwrap();
    expect(register_agent(&l, &m, unheld.encoded(), agent).await, 404, "not_found", None);
    expect(register_agent(&l, &m, "garbage", agent).await, 404, "not_found", None);
    let elsewhere = Warrant::create(&m.owner, &m.manager, HolderMatcher::new(m.mgr_holder.as_str()).unwrap(), "https://one.example",
        vec!["post".into(), "manage:agents".into()], Duration::days(30), &m.config_kp,
        Some(browserid_core::StatusRef { uri: "https://lists.example/status".into(), idx: 1 })).unwrap();
    expect(register_agent(&l, &m, elsewhere.encoded(), agent).await, 404, "not_found", None);

    // The cert names the manager, on a holder the grant covers.
    let (owner_dc, _occ, owner_dkp, _ockp) = issue_keys(&l, &m.owner).await;
    expect(manager_call(&l, path, &owner_dkp, body(&owner_dc, &grant, agent)).await, 403, "forbidden", Some("not_manager"));
    let (other_holder_cert, _cc, other_holder_kp, _ckp) = issue_keys_on(&l, &m.manager, Some(&format!("{}x", m.mgr_holder))).await;
    expect(manager_call(&l, path, &other_holder_kp, body(&other_holder_cert, &grant, agent)).await, 403, "forbidden", Some("not_manager"));

    // Warrants the registry would not sign today are planted in the store:
    // the register checks must hold on their own.
    let owner_uid = l.user_store.get_email(&m.owner).unwrap().unwrap().user_id;
    let own_list = format!("{}/.well-known/browserid-status", l.base);
    let plant = |audience: &str, scopes: Vec<ScopeEntry>, validity: Duration| -> String {
        let idx = l.user_store.get_or_allocate_status("warrant", &format!("planted|{audience}")).unwrap();
        let w = Warrant::create_v2(&m.owner, &m.manager,
            Binding::Holder { matcher: HolderMatcher::new(m.mgr_holder.as_str()).unwrap() }, audience, scopes.clone(),
            validity, &m.config_kp, browserid_core::StatusRef { uri: own_list.clone(), idx }).unwrap();
        l.user_store.upsert_warrant(WarrantRecord {
            id: 0, user_id: owner_uid, delegator_email: m.owner.clone(), agent_email: m.manager.clone(),
            audience: audience.into(), scopes: scopes.iter().map(|s| s.scope().to_string()).collect(),
            warrant: w.encoded().to_string(), status_idx: Some(idx), holder: Some(m.mgr_holder.clone()),
            config_cert: Some(m.config_cert.clone()), binding_id: None,
            signed_at: chrono::Utc::now(), expires_at: chrono::Utc::now() + validity,
        }).unwrap();
        w.encoded().to_string()
    };
    let entry = |v: Value| -> ScopeEntry { serde_json::from_value(v).unwrap() };

    // The grant is live: unexpired, unrevoked.
    let expired = plant("https://expired.example", vec!["post".into(), "manage:agents".into()], Duration::seconds(-600));
    expect(register_agent(&l, &m, &expired, agent).await, 422, "invalid_warrant", Some("grant_not_live"));
    let (dead, dead_id, _) = manager_grant(&l, &m, "https://dead.example", &["post", "manage:agents"]).await;
    let (status, _, _) = session_call(&l, &m.login_kp, &m.token, "POST", "/api/v1/warrants/revoke", Some(json!({"id": dead_id}))).await;
    assert_eq!(status, 204);
    expect(register_agent(&l, &m, &dead, agent).await, 422, "invalid_warrant", Some("grant_not_live"));

    // It carries the marker, bare; and no `as:` scope.
    let (plain, _, _) = manager_grant(&l, &m, "https://plain.example", &["post"]).await;
    expect(register_agent(&l, &m, &plain, agent).await, 422, "invalid_warrant", Some("not_passable"));
    let parameterized = plant("https://param.example", vec!["post".into(), entry(json!({"scope": "manage:agents", "mode": "prompt"}))], Duration::days(1));
    expect(register_agent(&l, &m, &parameterized, agent).await, 422, "invalid_warrant", Some("not_passable"));
    let with_as = plant("https://as.example", vec![ScopeEntry::from(format!("as:{}", m.owner)), "manage:agents".into()], Duration::days(1));
    expect(register_agent(&l, &m, &with_as, agent).await, 422, "invalid_warrant", Some("as_scope"));

    // The agent: one exact identity, and not the grantor.
    for bad in ["", "not-an-email", "*@example.com", "*", "a@b@example.com", "a b@example.com"] {
        expect(register_agent(&l, &m, &grant, bad).await, 400, "invalid_request", None);
    }
    expect(register_agent(&l, &m, &grant, &m.owner).await, 422, "invalid_warrant", Some("agent_is_grantor"));

    // Nothing above registered anything.
    let rows = warrant_rows(&l, &m).await;
    assert_eq!(row(&rows, grant_id)["agents"], json!([]));

    // The registry's own limit: registrations under one (grantor, manager).
    let (status, first) = register_agent(&l, &m, &grant, agent).await;
    assert_eq!(status, 200, "{first}");
    for i in 1..browserid_registrar::agents::MAX_AGENTS_PER_MANAGER {
        l.user_store.insert_agent_registration(StoredRegistration {
            id: 0, grantor: m.owner.clone(), manager: m.manager.clone(), agent: format!("filler-{i}@example.com"),
            status_uri: own_list.clone(), status_idx: l.user_store.get_or_allocate_status("agent", &format!("filler-{i}")).unwrap(),
            registration: "filler".into(), registered_at: chrono::Utc::now(),
        }).unwrap();
    }
    expect(register_agent(&l, &m, &grant, "one-too-many@example.com").await, 403, "forbidden", Some("registration_refused"));
    // One already registered is still returned.
    let (status, again) = register_agent(&l, &m, &grant, agent).await;
    assert_eq!((status.as_u16(), &again["registration"]), (200, &first["registration"]), "{again}");

    // Signing surfaces (core §5): a bare marker is signed and recorded (the
    // grants above); another `manage:` name, a parameterized marker, and the
    // marker beside an `as:` scope are not.
    let (status, body, _) = session_call(&l, &m.login_kp, &m.token, "POST", "/api/v1/warrants/allocate_status",
        Some(json!({"grantee": m.manager, "audience": "https://sign.example", "scopes": ["post", "manage:users"]}))).await;
    assert_eq!(status, 400, "{body}");
    let (status, body, _) = session_call(&l, &m.login_kp, &m.token, "POST", "/api/v1/warrants/allocate_status",
        Some(json!({"grantee": m.manager, "audience": "https://sign.example", "scopes": ["post", {"scope": "manage:agents", "mode": "prompt"}]}))).await;
    assert_eq!(status, 400, "{body}");
    let (status, body, _) = session_call(&l, &m.login_kp, &m.token, "POST", "/api/v1/warrants/register",
        Some(json!({"warrant": with_as, "config_cert": m.config_cert}))).await;
    assert_eq!((status.as_u16(), body["reason"].as_str()), (422, Some("warrant_invalid")), "{body}");
    let (status, body, _) = session_call(&l, &m.login_kp, &m.token, "POST", "/api/v1/warrants/register",
        Some(json!({"warrant": parameterized, "config_cert": m.config_cert}))).await;
    assert_eq!((status.as_u16(), body["reason"].as_str()), (422, Some("warrant_invalid")), "{body}");
}

/// A grant whose bit is on a hosted tenant's list (registry-api-v1 §5.7:
/// "the key that signs that list"): the registration is signed by the
/// tenant's key, not the registry's own, its bit is on the tenant's list,
/// and that served list shows it once set.
#[tokio::test]
async fn managed_agents_on_a_hosted_tenants_list_are_signed_by_the_tenant_key() {
    use browserid_broker::store::{EmailType, TenantStatus, WarrantRecord};
    use browserid_broker::tenant_keys::KeystoreKey;
    use browserid_core::chain::AgentRegistration;
    let keystore = || KeystoreKey::from_env_value(&"ab".repeat(32)).unwrap();
    let l = live_broker_with(|state| state.tenant_keystore = Some(keystore())).await;
    let tenant_domain = "tenant.example";
    let (tenant_pub, sealed) = keystore().generate_sealed(tenant_domain).unwrap();
    let tenant = l.user_store.create_tenant(tenant_domain, &tenant_pub, &sealed, None, "admin@example.org").unwrap();
    l.user_store.set_tenant_status(tenant_domain, TenantStatus::Active).unwrap();
    let tenant_keys = browserid_core::IssuerKeys::single(browserid_core::PublicKey::parse(&tenant_pub).unwrap()).unwrap();
    let tenant_list = format!("{}/status/{tenant_domain}", l.base);
    let tenant_path = format!("/status/{tenant_domain}");

    // The manager: an ordinary account with an auth cert.
    let manager = "agents-manager-tenant@gmail.com";
    broker_presentation(&l, manager, vec!["registry".into()]).await;
    let (mgr_cert, _cc, mgr_kp, _ckp) = issue_keys(&l, manager).await;
    let mgr_holder = browserid_core::device::DeviceCert::parse(&mgr_cert).unwrap().holder().as_str().to_string();

    // The owner: an identity at the tenant, on an account here, whose
    // recorded grant carries a ref on the tenant's list.
    let owner = format!("alice@{tenant_domain}");
    let owner_uid = l.user_store.create_user_no_password().unwrap();
    l.user_store.add_email_with_type(owner_uid, &owner, true, EmailType::Primary).unwrap();
    let config_kp = KeyPair::generate();
    let record = |grantor: &str, uid, audience: &str| -> String {
        let idx = l.user_store.tenant_status_allocate(tenant.id, &format!("grant|{grantor}|{audience}")).unwrap();
        let w = Warrant::create(grantor, manager, HolderMatcher::new(mgr_holder.as_str()).unwrap(), audience,
            vec!["post".into(), "manage:agents".into()], Duration::days(30), &config_kp,
            Some(browserid_core::StatusRef { uri: tenant_list.clone(), idx })).unwrap().encoded().to_string();
        l.user_store.upsert_warrant(WarrantRecord {
            id: 0, user_id: uid, delegator_email: grantor.into(), agent_email: manager.into(), audience: audience.into(),
            scopes: vec!["post".into(), "manage:agents".into()], warrant: w.clone(), status_idx: None,
            holder: Some(mgr_holder.clone()), config_cert: None, binding_id: None,
            signed_at: chrono::Utc::now(), expires_at: chrono::Utc::now() + Duration::days(30),
        }).unwrap();
        w
    };
    let grant = record(&owner, owner_uid, "https://one.example");
    let call = |warrant: String, agent: &'static str| {
        let body = json!({"device_cert": mgr_cert, "warrant": warrant, "agent": agent});
        manager_call(&l, "/api/v1/agents/register", &mgr_kp, body)
    };

    let (status, body) = call(grant.clone(), "worker-1@example.com").await;
    assert_eq!(status, 200, "{body}");
    let jws = body["registration"].as_str().unwrap().to_string();
    let reg = AgentRegistration::parse(&jws).unwrap();
    assert_eq!(reg.claims().status.uri, tenant_list);
    assert_eq!(reg.claims().grantor, owner);
    // Signed as the tenant's list is, not as the registry's own.
    let list = status_list_at(&l, &tenant_path).await;
    list.verify_issuer(&tenant_keys, &tenant_list).unwrap();
    reg.verify_issuer(&tenant_keys, &tenant_list).unwrap();
    assert!(reg.verify(&l.idp.public_key(), &tenant_list).is_err());
    assert!(!list.is_revoked(reg.claims().status.idx));
    // The same one again.
    let (status, body) = call(grant.clone(), "worker-1@example.com").await;
    assert_eq!((status.as_u16(), &body["registration"]), (200, &json!(jws)), "{body}");

    // A grantor outside the tenant's domain gets nothing on the tenant's list.
    let outsider = "agents-outsider@gmail.com";
    let outsider_uid = l.user_store.create_user_no_password().unwrap();
    l.user_store.add_email_with_type(outsider_uid, outsider, true, EmailType::Primary).unwrap();
    let foreign = record(outsider, outsider_uid, "https://two.example");
    let (status, body) = call(foreign, "worker-2@example.com").await;
    assert_eq!(status, 404, "{body}");

    // Retire: the bit is set on the tenant's served list. Registered anew,
    // the agent gets another index on that same list.
    let (status, body) = manager_call(&l, "/api/v1/agents/retire", &mgr_kp,
        json!({"device_cert": mgr_cert, "grantor": owner, "manager": manager, "agent": "worker-1@example.com"})).await;
    assert_eq!(status, 204, "{body}");
    let list = status_list_at(&l, &tenant_path).await;
    list.verify_issuer(&tenant_keys, &tenant_list).unwrap();
    assert!(list.is_revoked(reg.claims().status.idx));
    assert!(l.user_store.revoked_status_indices().unwrap().0.is_empty(), "nothing was set on the registry's own list");
    let (status, body) = call(grant.clone(), "worker-1@example.com").await;
    assert_eq!((status.as_u16(), body["reason"].as_str()), (409, Some("agent_revoked")), "{body}");
    let (status, body) = manager_call(&l, "/api/v1/agents/register", &mgr_kp,
        json!({"device_cert": mgr_cert, "warrant": grant, "agent": "worker-1@example.com", "renew": true})).await;
    assert_eq!(status, 200, "{body}");
    let again = AgentRegistration::parse(body["registration"].as_str().unwrap()).unwrap();
    assert_eq!(again.claims().status.uri, reg.claims().status.uri);
    assert_ne!(again.claims().status.idx, reg.claims().status.idx);
    let list = status_list_at(&l, &tenant_path).await;
    assert!(list.is_revoked(reg.claims().status.idx) && !list.is_revoked(again.claims().status.idx));
    assert!(l.user_store.revoked_status_indices().unwrap().0.is_empty());
}
