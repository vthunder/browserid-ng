//! Device-model warrant consent flow, end to end over HTTP:
//! an agent (holding an IdP-signed agent device cert) raises
//! `POST /warrant/request`; the delegator's consent surface signs the
//! device-shaped warrant with the config key and responds; the agent polls
//! `POST /warrant/poll` and receives `warrant~config_cert`; combined with a
//! minted access cert + assertion, the full 4-object presentation verifies.

mod common;

use std::sync::Arc;

use axum_test::TestServer;
use browserid_broker::{routes, AppState, InMemorySessionStore, InMemoryUserStore};
use browserid_core::device::{
    AccessPresentation, AccessRequest, DeviceCert, Holder, HolderMatcher, Purpose, Warrant,
};
use browserid_core::{Assertion, KeyPair, StatusRef};
use chrono::Duration;
use common::{create_user, MockEmailSender};
use serde_json::{json, Value};

const DOMAIN: &str = "localhost:3000";
const DELEGATOR: &str = "alice@example.com";
const AGENT: &str = "alice+bot@example.com";
const AUDIENCE: &str = "https://notes.example.com";

/// A test server whose IdP keypair we keep, so the test can mint the agent's
/// device cert exactly as `/agent-provision/complete` would.
fn make_server() -> (TestServer, MockEmailSender, KeyPair, Arc<InMemoryUserStore>) {
    let keypair = KeyPair::generate();
    let email_sender = Arc::new(MockEmailSender::new());
    let store = Arc::new(InMemoryUserStore::new());
    let mut state = AppState::new_with_arcs(
        keypair.clone(),
        DOMAIN.to_string(),
        store.clone(),
        Arc::new(InMemorySessionStore::new()),
        email_sender.clone(),
    );
    state.agent_provisioning_enabled = true;
    let server = TestServer::new(routes::create_router(Arc::new(state))).unwrap();
    (server, MockEmailSender { sent: email_sender.sent.clone(), notices: email_sender.notices.clone() }, keypair, store)
}

async fn csrf(server: &TestServer, session: &str) -> String {
    server
        .get("/wsapi/session_context")
        .add_cookie(cookie::Cookie::new("browserid_session", session.to_string()))
        .await
        .json::<Value>()["csrf_token"]
        .as_str()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn agent_warrant_request_consent_poll_and_full_presentation() {
    let (server, sender, idp_kp, store) = make_server();
    let session = create_user(&server, &sender, DELEGATOR, "testpassword").await;
    let sess = common::registry::api_login(&server, &session, "testpassword").await;

    // The agent's IdP-signed authentication device cert (what paired
    // provisioning issues), and the browser's config cert covering the
    // delegator's `+` namespace (what login issuance deposits).
    // The agent is an isolated holder in the `agents` namespace (`<id>` matcher);
    // the delegator's browser config cert carries its own browsers holder.
    let agent_holder = Holder::new("ag.bot").unwrap();
    let agent_kp = KeyPair::generate();
    let agent_cert = DeviceCert::create(
        DOMAIN, &agent_kp.public_key(), Purpose::Authentication, agent_holder.clone(),
        vec![AGENT.to_string()], Duration::days(90), &idp_kp, None,
    )
    .unwrap();
    let config_kp = KeyPair::generate();
    let config_cert = DeviceCert::create(
        DOMAIN, &config_kp.public_key(), Purpose::Authorization, Holder::new("br.main").unwrap(),
        vec![DELEGATOR.to_string(), "alice+*@example.com".to_string()],
        Duration::days(90), &idp_kp, None,
    )
    .unwrap();
    common::record_config_cert(&store, DELEGATOR, &config_cert);

    // 1. The agent raises a consent request.
    let r = common::registry::warrant_request(&server, DOMAIN, &agent_kp, json!({
            "device_cert": agent_cert.encoded(),
            "identity": AGENT,
            "grants": [{ "audience": AUDIENCE, "scopes": ["post", "read"] }],
            "label": "test bot",
        }))
        .await;
    assert_eq!(r.status_code(), 200, "request: {:?}", r.text());
    let req_body: Value = r.json();
    let code = req_body["code"].as_str().unwrap().to_string();
    assert!(req_body["verification_uri_complete"].as_str().unwrap().contains(&code));

    // A cert from a rogue key is refused.
    let rogue = KeyPair::generate();
    let rogue_cert = DeviceCert::create(
        DOMAIN, &agent_kp.public_key(), Purpose::Authentication, agent_holder.clone(),
        vec![AGENT.to_string()], Duration::days(90), &rogue, None,
    )
    .unwrap();
    let r = common::registry::warrant_request(&server, DOMAIN, &agent_kp, json!({ "device_cert": rogue_cert.encoded(), "identity": AGENT,
            "grants": [{ "audience": AUDIENCE }] }))
        .await;
    assert_ne!(r.status_code(), 200, "rogue-signed device cert must be refused");

    // 2. Poll while pending.
    let r = server.post("/warrant/poll").json(&json!({ "code": code })).await;
    assert_eq!(r.status_code(), 200, "{:?}", r.text());
    assert_eq!(r.json::<Value>()["status"], "pending");

    // 3. The delegator's consent page: list, then sign + respond.
    let listed: Value = common::registry::api_get(&server, &sess, "/api/v1/requests")
        .await
        .json();
    let reqs = listed["requests"].as_array().unwrap();
    assert_eq!(reqs.len(), 1, "consent inbox shows the request: {listed}");
    assert_eq!(reqs[0]["agent_email"], AGENT);
    assert_eq!(reqs[0]["delegator_email"], DELEGATOR);
    let grant = &reqs[0]["grants"][0];
    assert_eq!(grant["audience"], AUDIENCE);
    let status_idx = grant["status_idx"].as_u64().expect("status idx allocated");
    let status_uri = listed["status_uri"].as_str().unwrap().to_string();

    let warrant = Warrant::create(
        AGENT, AGENT, HolderMatcher::new("ag.bot").unwrap(), AUDIENCE,
        vec!["post".into(), "read".into()], Duration::days(90), &config_kp,
        Some(StatusRef { uri: status_uri, idx: status_idx }),
    )
    .unwrap();
    let _c = csrf(&server, &session).await;
    let r = common::registry::api_post(&server, &sess, "/api/v1/requests/respond", json!({
            "code": code, "approve": true,
            "warrants": [warrant.encoded()],
            "config_cert": config_cert.encoded(),
        }))
        .await;
    assert_eq!(r.status_code(), 200, "respond: {:?}", r.text());

    // 4. The agent polls and receives warrant~config_cert (single delivery).
    let r = server.post("/warrant/poll").json(&json!({ "code": code })).await;
    assert_eq!(r.status_code(), 200, "{:?}", r.text());
    let poll: Value = r.json();
    assert_eq!(poll["status"], "approved", "{poll}");
    let tail = poll["grants"][0]["warrant"].as_str().unwrap().to_string();
    assert_eq!(tail, format!("{}~{}", warrant.encoded(), config_cert.encoded()));
    let r = server.post("/warrant/poll").json(&json!({ "code": code })).await;
    assert_ne!(r.status_code(), 200, "single delivery: second poll must fail");

    // 5. Registry: the grant is reviewable on the delegator's account.
    let warrants: Value = common::registry::api_get(&server, &sess, "/api/v1/warrants")
        .await
        .json();
    let w = &warrants["warrants"][0];
    assert_eq!(w["agent_email"], AGENT);
    assert_eq!(w["holder"], "ag.bot");
    assert_eq!(w["config_cert"], config_cert.encoded());

    // 6. Full presentation: mint an access cert with the agent device key,
    //    sign an assertion, splice the delivered tail, verify the join.
    let access_kp = KeyPair::generate();
    let areq = AccessRequest::create(
        DOMAIN, AGENT, agent_holder.clone(), &access_kp.public_key(), "jti-w1", &agent_kp,
    )
    .unwrap();
    let minted: Value = server
        .post("/access/mint")
        .json(&json!({ "device_cert": agent_cert.encoded(), "access_request": areq.encoded() }))
        .await
        .json();
    assert_eq!(minted["success"], true, "mint: {minted}");
    let assertion = Assertion::create(AUDIENCE, Duration::minutes(5), &access_kp).unwrap();
    let presentation = format!(
        "{}~{}~{}",
        minted["access_cert"].as_str().unwrap(),
        assertion.encoded(),
        tail
    );
    let verified = AccessPresentation::parse(&presentation)
        .unwrap()
        .verify(AUDIENCE, |_| Ok(idp_kp.public_key()))
        .expect("agent presentation verifies");
    assert_eq!(verified.email, AGENT);
    assert_eq!(verified.holder, agent_holder);
    assert_eq!(verified.scopes, vec!["post".to_string(), "read".to_string()]);
}

/// The consent-side holder guard (holder-authorization model, stage 3): a signed
/// warrant whose matcher is a bare `*` or a *foreign* holder (one the agent's
/// own holder isn't covered by) must be refused by `respond`, even though the
/// warrant is validly signed for the right identifier + audience.
#[tokio::test]
async fn respond_rejects_overbroad_or_foreign_holder() {
    let (server, sender, idp_kp, store) = make_server();
    let session = create_user(&server, &sender, DELEGATOR, "testpassword").await;
    let sess = common::registry::api_login(&server, &session, "testpassword").await;

    let agent_holder = Holder::new("ag.bot").unwrap();
    let agent_kp = KeyPair::generate();
    let agent_cert = DeviceCert::create(
        DOMAIN, &agent_kp.public_key(), Purpose::Authentication, agent_holder.clone(),
        vec![AGENT.to_string()], Duration::days(90), &idp_kp, None,
    )
    .unwrap();
    let config_kp = KeyPair::generate();
    let config_cert = DeviceCert::create(
        DOMAIN, &config_kp.public_key(), Purpose::Authorization, Holder::new("br.main").unwrap(),
        vec![DELEGATOR.to_string(), "alice+*@example.com".to_string()],
        Duration::days(90), &idp_kp, None,
    )
    .unwrap();
    common::record_config_cert(&store, DELEGATOR, &config_cert);

    // Raise a request; grab its code + status ref.
    let listed_code = {
        let r = common::registry::warrant_request(&server, DOMAIN, &agent_kp, json!({ "device_cert": agent_cert.encoded(), "identity": AGENT,
                "grants": [{ "audience": AUDIENCE, "scopes": ["post"] }], "label": "bot" }))
            .await;
        assert_eq!(r.status_code(), 200, "request: {:?}", r.text());
        r.json::<Value>()["code"].as_str().unwrap().to_string()
    };
    let listed: Value = common::registry::api_get(&server, &sess, "/api/v1/requests")
        .await
        .json();
    let grant = &listed["requests"][0]["grants"][0];
    let status_idx = grant["status_idx"].as_u64().unwrap();
    let status_uri = listed["status_uri"].as_str().unwrap().to_string();
    // The request surfaces the agent's holder for the consent page to bind to.
    assert_eq!(listed["requests"][0]["holder"], "ag.bot");
    let _c = csrf(&server, &session).await;

    // Helper: sign a warrant with the given matcher and try to respond.
    let attempt = |matcher: &str| {
        let w = Warrant::create(
            AGENT, AGENT, HolderMatcher::new(matcher).unwrap(), AUDIENCE, vec!["post".into()],
            Duration::days(90), &config_kp,
            Some(StatusRef { uri: status_uri.clone(), idx: status_idx }),
        )
        .unwrap();
        common::registry::api_post(&server, &sess, "/api/v1/requests/respond", json!({ "code": listed_code, "approve": true,
                "warrants": [w.encoded()], "config_cert": config_cert.encoded() }))
    };

    // Bare `*` — over-broad, fungible across all the user's holders.
    assert_ne!(attempt("*").await.status_code(), 200, "bare `*` matcher must be refused");
    // A foreign holder / namespace the agent isn't in.
    assert_ne!(attempt("svc.other").await.status_code(), 200, "foreign `<id>` must be refused");
    assert_ne!(attempt("zz.*").await.status_code(), 200, "foreign `<ns>.*` must be refused");
    // The correct isolated matcher (and its true namespace wildcard) are accepted.
    assert_eq!(attempt("ag.bot").await.status_code(), 200, "the agent's own `<id>` is accepted");
}

/// Status bleed (Dan, 2026-07-27): warrant status indices are stable per
/// (user, agent, audience, scopes), so after revoking a grant, a FRESH
/// approval of the same subject reused the still-set bit and the new warrant
/// was born revoked. A consent-flow re-approval must reactivate the index.
/// Also pinned here: a signed warrant embedding a status ref other than the
/// allocated one is refused — the ref arms the revoke lever, so it must be
/// provably the grant's own.
#[tokio::test]
async fn revoked_subject_reactivates_on_fresh_consent_approval() {
    let (server, sender, idp_kp, store) = make_server();
    let session = create_user(&server, &sender, DELEGATOR, "testpassword").await;
    let sess = common::registry::api_login(&server, &session, "testpassword").await;

    let agent_holder = Holder::new("ag.bot").unwrap();
    let agent_kp = KeyPair::generate();
    let agent_cert = DeviceCert::create(
        DOMAIN, &agent_kp.public_key(), Purpose::Authentication, agent_holder.clone(),
        vec![AGENT.to_string()], Duration::days(90), &idp_kp, None,
    )
    .unwrap();
    let config_kp = KeyPair::generate();
    let config_cert = DeviceCert::create(
        DOMAIN, &config_kp.public_key(), Purpose::Authorization, Holder::new("br.main").unwrap(),
        vec![DELEGATOR.to_string(), "alice+*@example.com".to_string()],
        Duration::days(90), &idp_kp, None,
    )
    .unwrap();
    common::record_config_cert(&store, DELEGATOR, &config_cert);

    // One full consent round: request → sign → approve → deliver.
    let round = |label: &'static str| {
        let server = &server;
        let sess = &sess;
        let session = session.clone();
        let agent_cert = agent_cert.encoded().to_string();
        let agent_kp = &agent_kp;
        let config_kp = &config_kp;
        let config_cert = config_cert.encoded().to_string();
        async move {
            let r = common::registry::warrant_request(server, DOMAIN, agent_kp, json!({ "device_cert": agent_cert, "identity": AGENT,
                    "grants": [{ "audience": AUDIENCE, "scopes": ["post"] }], "label": label }))
                .await;
            assert_eq!(r.status_code(), 200, "{label} request: {:?}", r.text());
            let code = r.json::<Value>()["code"].as_str().unwrap().to_string();
            let listed: Value = common::registry::api_get(server, sess, "/api/v1/requests")
                .await
                .json();
            let req0 = &listed["requests"][0];
            let status_idx = req0["grants"][0]["status_idx"].as_u64().unwrap();
            let status_uri = listed["status_uri"].as_str().unwrap().to_string();
            let w = Warrant::create(
                AGENT, AGENT, HolderMatcher::new("ag.bot").unwrap(), AUDIENCE, vec!["post".into()],
                Duration::days(90), config_kp,
                Some(StatusRef { uri: status_uri, idx: status_idx }),
            )
            .unwrap();
            let _c = csrf(server, &session).await;
            let r = common::registry::api_post(server, sess, "/api/v1/requests/respond", json!({ "code": code, "approve": true,
                    "warrants": [w.encoded()], "config_cert": config_cert }))
                .await;
            assert_eq!(r.status_code(), 200, "{label} respond: {:?}", r.text());
            let poll: Value = server.post("/warrant/poll").json(&json!({ "code": code })).await.json();
            assert_eq!(poll["status"], "approved", "{label}: {poll}");
            status_idx
        }
    };

    let idx1 = round("first").await;

    // The delegator revokes the grant.
    let listed: Value = common::registry::api_get(&server, &sess, "/api/v1/warrants")
        .await
        .json();
    let row = &listed["warrants"][0];
    assert_eq!(row["revoked"], false, "{listed}");
    let id = row["id"].as_u64().unwrap();
    let _c = csrf(&server, &session).await;
    let r = common::registry::api_post(&server, &sess, "/api/v1/warrants/revoke", json!({ "id": id }))
        .await;
    assert_eq!(r.status_code(), 204, "revoke: {:?}", r.text());
    let listed: Value = common::registry::api_get(&server, &sess, "/api/v1/warrants")
        .await
        .json();
    assert_eq!(listed["warrants"][0]["revoked"], true, "{listed}");

    // A fresh approval of the SAME key allocates a FRESH index (registry-
    // api-v1 §5.4: a later grant never revives revoked bytes); the new
    // warrant is not born revoked.
    let idx2 = round("second").await;
    assert_ne!(idx1, idx2, "a revoked key allocates a fresh index");
    let listed: Value = common::registry::api_get(&server, &sess, "/api/v1/warrants")
        .await
        .json();
    assert_eq!(
        listed["warrants"][0]["revoked"], false,
        "a freshly approved warrant must not inherit the revoked bit: {listed}"
    );

    // Forged ref: a warrant embedding a DIFFERENT index than the allocated
    // one is refused at respond — the ref arms the revoke lever.
    let r = common::registry::warrant_request(&server, DOMAIN, &agent_kp, json!({ "device_cert": agent_cert.encoded(), "identity": AGENT,
            "grants": [{ "audience": "https://third.example", "scopes": ["post"] }] }))
        .await;
    let code = r.json::<Value>()["code"].as_str().unwrap().to_string();
    let listed: Value = common::registry::api_get(&server, &sess, "/api/v1/requests")
        .await
        .json();
    let status_uri = listed["status_uri"].as_str().unwrap().to_string();
    let real_idx = listed["requests"][0]["grants"][0]["status_idx"].as_u64().unwrap();
    let forged = Warrant::create(
        AGENT, AGENT, HolderMatcher::new("ag.bot").unwrap(), "https://third.example",
        vec!["post".into()], Duration::days(90), &config_kp,
        Some(StatusRef { uri: status_uri, idx: real_idx + 1000 }),
    )
    .unwrap();
    let _c = csrf(&server, &session).await;
    let r = common::registry::api_post(&server, &sess, "/api/v1/requests/respond", json!({ "code": code, "approve": true,
            "warrants": [forged.encoded()], "config_cert": config_cert.encoded() }))
        .await;
    assert_ne!(r.status_code(), 200, "a warrant with someone else's status index must be refused");
    assert!(r.text().contains("status ref"), "{}", r.text());
}

/// Scope ENTRIES with parameters (spec §5: cap / counterparties /
/// max_duration, audience-enforced) ride the filed lane verbatim: the inbox
/// shows the entry, `respond` refuses a record that dropped the parameter,
/// accepts the exact record, and the registry lists the entry as signed.
#[tokio::test]
async fn filed_warrant_request_preserves_scope_parameters_verbatim() {
    use browserid_core::device::{BindingSet, Binding, ScopeEntry, ScopeParams, Cap};
    let (server, sender, idp_kp, store) = make_server();
    let session = create_user(&server, &sender, DELEGATOR, "testpassword").await;
    let sess = common::registry::api_login(&server, &session, "testpassword").await;

    let agent_holder = Holder::new("ag.bot").unwrap();
    let agent_kp = KeyPair::generate();
    let agent_cert = DeviceCert::create(
        DOMAIN, &agent_kp.public_key(), Purpose::Authentication, agent_holder.clone(),
        vec![AGENT.to_string()], Duration::days(90), &idp_kp, None,
    )
    .unwrap();
    let config_kp = KeyPair::generate();
    let config_cert = DeviceCert::create(
        DOMAIN, &config_kp.public_key(), Purpose::Authorization, Holder::new("br.main").unwrap(),
        vec![DELEGATOR.to_string(), "alice+*@example.com".to_string()],
        Duration::days(90), &idp_kp, None,
    )
    .unwrap();
    common::record_config_cert(&store, DELEGATOR, &config_cert);

    let entry = json!({ "scope": "pay:transfer",
        "cap": { "amount": "20.00", "currency": "USD", "window": "P30D" },
        "counterparties": ["*@acme.example"] });
    let custodian = "https://pay.example";

    // Malformed parameters are refused at request time (never signed into a
    // record nobody can honor).
    for bad in [
        json!({ "scope": "pay:transfer", "cap": { "amount": "1e3", "currency": "USD" } }),
        json!({ "scope": "pay:transfer", "cap": { "amount": "1", "currency": "usd" } }),
        json!({ "scope": "pay:transfer", "cap": { "amount": "1", "currency": "USD", "window": "30 days" } }),
        json!({ "scope": "pay:transfer", "max_per_day": 3 }),
        json!({ "scope": "contract:agreement", "counterparties": ["not-an-email"] }),
        json!({ "scope": "contract:agreement", "max_duration": "P" }),
    ] {
        let r = common::registry::warrant_request(&server, DOMAIN, &agent_kp, json!({ "device_cert": agent_cert.encoded(), "identity": AGENT,
                "grants": [{ "audience": custodian, "scopes": [bad] }] }))
            .await;
        assert_ne!(r.status_code(), 200, "malformed parameter must be refused: {bad}");
    }

    let r = common::registry::warrant_request(&server, DOMAIN, &agent_kp, json!({ "device_cert": agent_cert.encoded(), "identity": AGENT,
            "grants": [{ "audience": custodian, "scopes": [entry.clone(), "read"] }], "label": "spender" }))
        .await;
    assert_eq!(r.status_code(), 200, "request: {:?}", r.text());
    let code = r.json::<Value>()["code"].as_str().unwrap().to_string();

    // The inbox carries the entry verbatim (the card renders it from the
    // wallet-owned label table).
    let listed: Value = common::registry::api_get(&server, &sess, "/api/v1/requests").await.json();
    let grant = &listed["requests"][0]["grants"][0];
    assert_eq!(grant["scopes"][0], entry, "inbox: {listed}");
    assert_eq!(grant["scopes"][1], "read");
    let status_idx = grant["status_idx"].as_u64().unwrap();
    let status_uri = listed["status_uri"].as_str().unwrap().to_string();
    let status = StatusRef { uri: status_uri, idx: status_idx };

    let signed = |scopes: Vec<ScopeEntry>| {
        browserid_core::device::Warrant::create_v2(
            AGENT, AGENT,
            BindingSet::One(Binding::Holder { matcher: HolderMatcher::new("ag.bot").unwrap() }),
            custodian, scopes, Duration::days(90), &config_kp, status.clone(),
        )
        .unwrap()
    };
    let _c = csrf(&server, &session).await;

    // A record that DROPPED the parameters is not the grant that was asked for.
    let loose = signed(vec!["pay:transfer".into(), "read".into()]);
    let r = common::registry::api_post(&server, &sess, "/api/v1/requests/respond", json!({
        "code": code, "approve": true, "warrants": [loose.encoded()], "config_cert": config_cert.encoded() })).await;
    assert_ne!(r.status_code(), 200, "loosened record must be refused");
    assert!(r.text().contains("scope_mismatch"), "{:?}", r.text());

    // The exact record is accepted...
    let exact = signed(vec![
        ScopeEntry::Parameterized(ScopeParams {
            scope: "pay:transfer".into(), mode: None,
            cap: Some(Cap { amount: "20.00".into(), currency: "USD".into(), window: Some("P30D".into()) }),
            counterparties: Some(vec!["*@acme.example".into()]), max_duration: None, min_reputation: None,
        }),
        "read".into(),
    ]);
    let r = common::registry::api_post(&server, &sess, "/api/v1/requests/respond", json!({
        "code": code, "approve": true, "warrants": [exact.encoded()], "config_cert": config_cert.encoded() })).await;
    assert_eq!(r.status_code(), 200, "respond: {:?}", r.text());

    // ...delivered verbatim to the agent, and listed with its parameters in
    // the delegator's registry.
    let poll: Value = server.post("/warrant/poll").json(&json!({ "code": code })).await.json();
    let tail = poll["grants"][0]["warrant"].as_str().unwrap();
    let delivered = browserid_core::device::Warrant::parse(tail.split('~').next().unwrap()).unwrap();
    assert_eq!(delivered.claims().scopes[0].cap().unwrap().amount, "20.00");
    assert_eq!(delivered.claims().scopes[0].counterparties(), Some(&["*@acme.example".to_string()][..]));
    let warrants: Value = common::registry::api_get(&server, &sess, "/api/v1/warrants").await.json();
    assert_eq!(warrants["warrants"][0]["scopes"][0], entry, "registry: {warrants}");
}
