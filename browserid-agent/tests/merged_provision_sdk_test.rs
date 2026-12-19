//! Merged one-approval provisioning, driven by the SDK end to end over HTTP:
//! `request_provision` (pubkey + handle + namespace + grants) → the approval
//! page (simulated here: session + `prepare` + client-signed warrant +
//! `complete`) → `wait()` returns the device credential AND the warrant in one
//! pickup → `into_agent()` yields a `DeviceAgent` whose 4-object presentation
//! verifies.

use std::sync::{Arc, RwLock};

use browserid_agent::{request_provision, request_provision_as_itself, GrantRequest};
use browserid_broker::{
    routes, AppState, EmailSender, InMemorySessionStore, InMemoryUserStore,
};
use browserid_core::device::{
    AccessPresentation, DeviceCert, Holder, HolderMatcher, Purpose, Warrant,
};
use browserid_core::{KeyPair, StatusRef};
use chrono::Duration;
use serde_json::{json, Value};

const DELEGATOR: &str = "alice@example.com";
const AGENT: &str = "alice+poster@example.com";
const AUDIENCE: &str = "sbo+raw://avail:turing:506/";

/// Captures verification codes so the test can complete user creation.
#[derive(Default)]
struct MockEmailSender {
    sent: RwLock<Vec<(String, String)>>,
}
impl EmailSender for MockEmailSender {
    fn send_verification(&self, email: &str, code: &str) -> Result<(), String> {
        self.sent.write().unwrap().push((email.to_string(), code.to_string()));
        Ok(())
    }
    fn send_password_reset(&self, email: &str, code: &str) -> Result<(), String> {
        self.sent.write().unwrap().push((email.to_string(), code.to_string()));
        Ok(())
    }
}

async fn start_broker() -> (String, KeyPair, Arc<MockEmailSender>, Arc<InMemoryUserStore>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let domain = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    let keypair = KeyPair::generate();
    let idp_key = KeyPair::from_seed(&keypair.secret_bytes()[..]).unwrap();
    let sender = Arc::new(MockEmailSender::default());
    let store = Arc::new(InMemoryUserStore::new());
    let mut state = AppState::new_with_arcs(
        keypair,
        domain.clone(),
        store.clone(),
        Arc::new(InMemorySessionStore::new()),
        sender.clone(),
    );
    state.agent_provisioning_enabled = true;
    let app = routes::create_router(Arc::new(state));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{domain}"), idp_key, sender, store)
}

/// Record `cert` as an unretired cert of `email`'s account — what
/// `/device/issue` does at login issuance. Since audit 2026-11 (D2) the
/// registrar signs approvals only with a config cert the account has
/// recorded (mirror of the broker tests' `common::record_config_cert`).
fn record_config_cert(store: &InMemoryUserStore, email: &str, cert: &DeviceCert) {
    use browserid_broker::store::{DeviceCertRecord, UserStore};
    let user = store.get_user_by_email(email).unwrap().expect("account");
    let c = cert.claims();
    let ts = |secs: i64| chrono::DateTime::from_timestamp(secs, 0).unwrap();
    store
        .insert_device_cert(DeviceCertRecord {
            id: 0,
            user_id: user.id,
            identities: c.identities.clone(),
            purpose: "authorization".into(),
            holder: c.holder.as_str().to_string(),
            pubkey: c.public_key.to_typed(),
            iss: c.iss.clone(),
            issued_at: ts(c.iat),
            expires_at: ts(c.exp),
            revoked_at: None,
            status_uri: None,
            status_idx: None,
            prov: "smtp".into(),
            login_key_id: None,
        })
        .unwrap();
}

/// The signed-in browser: create the account via the unified sign-in code
/// lane (stage_user retired in 8gqm), then authenticate — completion mints
/// no session, the password login does.
async fn create_user(base: &str, sender: &MockEmailSender, http: &reqwest::Client) -> String {
    let r = http
        .post(format!("{base}/wsapi/stage_signin_code"))
        .json(&json!({ "email": DELEGATOR, "pass": "testpassword" }))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "stage_signin_code: {}", r.status());
    let code = sender
        .sent
        .read()
        .unwrap()
        .iter()
        .rev()
        .find(|(e, _)| e == DELEGATOR)
        .map(|(_, c)| c.clone())
        .expect("verification code sent");
    let r = http
        .post(format!("{base}/wsapi/complete_signin_code"))
        .json(&json!({ "email": DELEGATOR, "token": code }))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "complete_signin_code: {}", r.status());
    let r = http
        .post(format!("{base}/wsapi/authenticate_user"))
        .json(&json!({ "email": DELEGATOR, "pass": "testpassword" }))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "authenticate_user: {}", r.status());
    // (reqwest's cookie feature is off — read the Set-Cookie header directly)
    r.headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|v| {
            v.strip_prefix("browserid_session=")
                .map(|rest| rest.split(';').next().unwrap_or(rest).to_string())
        })
        .expect("session cookie")
}

#[tokio::test]
async fn sdk_merged_provision_roundtrip() {
    let (base, idp_key, sender, store) = start_broker().await;
    let http = reqwest::Client::new();
    let session = create_user(&base, &sender, &http).await;
    let cookie = format!("browserid_session={session}");

    // 1. The service (SDK side) starts pairing with a bundled grant.
    let pending = request_provision(
        &base,
        Some("alice+poster"),
        Some("services"),
        &[GrantRequest { audience: AUDIENCE.into(), scopes: vec!["action:post".into()] }],
        Some("mingo poster"),
        None,
        None,
    )
    .await
    .expect("request_provision");
    assert!(pending.verification_uri_complete.contains(&pending.code));

    // 2. The approval page (simulated): csrf → prepare → sign → complete.
    let csrf = http
        .get(format!("{base}/wsapi/session_context"))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["csrf_token"]
        .as_str()
        .unwrap()
        .to_string();
    let prep: Value = http
        .post(format!("{base}/agent-provision/prepare"))
        .header("cookie", &cookie)
        .json(&json!({ "csrf": csrf, "code": pending.code, "identity_email": DELEGATOR }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prep["success"], true, "prepare: {prep}");
    assert_eq!(prep["agent_email"], AGENT);
    let holder = prep["holder"].as_str().unwrap().to_string();
    let status_uri = prep["status_uri"].as_str().unwrap().to_string();
    let status_idx = prep["grants"][0]["status_idx"].as_u64().unwrap();

    // The browser's config cert (deposited at login) signs the warrant.
    let config_kp = KeyPair::generate();
    let config_cert = DeviceCert::create(
        &base.trim_start_matches("http://"), &config_kp.public_key(), Purpose::Authorization,
        Holder::new("br.main").unwrap(),
        vec![DELEGATOR.to_string(), "alice+*@example.com".to_string()],
        Duration::days(90), &idp_key, None,
    )
    .unwrap();
    record_config_cert(&store, DELEGATOR, &config_cert);
    // The page signs grantor = the APPROVING identity, grantee = the agent —
    // a named agent acts ON BEHALF OF the human who approved it. (It used to
    // sign AGENT for both, which made the on-behalf shape unreachable; the
    // registrar now rejects that mismatch. Bean browserid-ng-8v6c.)
    let warrant = Warrant::create(
        DELEGATOR, AGENT, HolderMatcher::new(&holder).unwrap(), AUDIENCE, vec!["action:post".into()],
        Duration::days(90), &config_kp,
        Some(StatusRef { uri: status_uri, idx: status_idx }),
    )
    .unwrap();
    let r: Value = http
        .post(format!("{base}/agent-provision/complete"))
        .header("cookie", &cookie)
        .json(&json!({
            "csrf": csrf, "code": pending.code, "approve": true,
            "identity_email": DELEGATOR,
            "warrants": [warrant.encoded()], "config_cert": config_cert.encoded(),
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["success"], true, "complete: {r}");

    // 3. One pickup: credential + grant; the agent presents end to end.
    let provisioned = pending.wait().await.expect("wait");
    assert_eq!(provisioned.grants.len(), 1);
    assert_eq!(provisioned.grants[0].0, AUDIENCE);
    let mut agent = provisioned.into_agent().expect("into_agent");
    assert_eq!(agent.email(), AGENT);
    let bundle = agent.assertion_for(AUDIENCE).await.expect("assertion_for");
    let verified = AccessPresentation::parse(&bundle)
        .unwrap()
        .verify(AUDIENCE, |_| Ok(idp_key.public_key()))
        .expect("presentation verifies");
    // The two roles the core has always modelled, now actually distinct: the
    // write is ATTRIBUTED to the human who approved, and the ACTOR of record is
    // the agent that signed.
    assert_eq!(verified.email, DELEGATOR, "attributed to the approving identity");
    assert_eq!(verified.grantee, AGENT, "acted by the agent");
    assert_eq!(verified.holder.as_str(), holder);
    assert_eq!(verified.scopes, vec!["action:post".to_string()]);
}

/// A service with an address of its own: the request names it, and the
/// warrant has it as its own authority. The owner is nowhere in it.
#[tokio::test]
async fn sdk_provisions_a_service_that_acts_as_itself() {
    let (base, idp_key, sender, store) = start_broker().await;
    let http = reqwest::Client::new();
    let session = create_user(&base, &sender, &http).await;
    let cookie = format!("browserid_session={session}");
    let grants = [GrantRequest { audience: AUDIENCE.into(), scopes: vec!["action:post".into()] }];
    let pending = request_provision_as_itself(&base, AGENT, Some("services"), &grants, Some("Poster"), None).await.expect("request");

    let csrf = http
        .get(format!("{base}/wsapi/session_context"))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["csrf_token"]
        .as_str()
        .unwrap()
        .to_string();
    let post = async |path: &str, mut body: Value| -> Value {
        body["csrf"] = json!(csrf);
        body["code"] = json!(pending.code);
        http.post(format!("{base}{path}")).header("cookie", &cookie).json(&body).send().await.unwrap().json().await.unwrap()
    };
    // What the approval page decides its screens from.
    let info = post("/agent-provision/info", json!({})).await;
    assert_eq!((info["grantee"].as_str(), info["grantor"].as_str()), (Some(AGENT), Some("self")), "{info}");

    let named = json!({ "identity_email": DELEGATOR, "identity_mode": "handle", "handle": "alice+poster" });
    let prep = post("/agent-provision/prepare", named.clone()).await;
    assert_eq!(prep["agent_email"], AGENT, "{prep}");
    let holder = prep["holder"].as_str().unwrap();
    let config_kp = KeyPair::generate();
    let config_cert = DeviceCert::create(
        base.trim_start_matches("http://"),
        &config_kp.public_key(),
        Purpose::Authorization,
        Holder::new("br.main").unwrap(),
        vec![DELEGATOR.to_string()],
        Duration::days(90),
        &idp_key,
        None,
    )
    .unwrap();
    record_config_cert(&store, DELEGATOR, &config_cert);
    let complete = |grantor: &str| {
        let status = StatusRef { uri: prep["status_uri"].as_str().unwrap().into(), idx: prep["grants"][0]["status_idx"].as_u64().unwrap() };
        let matcher = HolderMatcher::new(holder).unwrap();
        let warrant = Warrant::create(grantor, AGENT, matcher, AUDIENCE, vec!["action:post".into()], Duration::days(90), &config_kp, Some(status)).unwrap();
        let mut body = named.clone();
        body["approve"] = json!(true);
        body["warrants"] = json!([warrant.encoded()]);
        body["config_cert"] = json!(config_cert.encoded());
        body
    };
    // On the owner's behalf is refused, as the request asked.
    let refused = post("/agent-provision/complete", complete(DELEGATOR)).await;
    assert_ne!(refused["success"], true, "{refused}");
    let done = post("/agent-provision/complete", complete(AGENT)).await;
    assert_eq!(done["success"], true, "{done}");

    let mut agent = pending.wait().await.expect("wait").into_agent().expect("into_agent");
    let bundle = agent.assertion_for(AUDIENCE).await.expect("assertion_for");
    let verified = AccessPresentation::parse(&bundle).unwrap().verify(AUDIENCE, |_| Ok(idp_key.public_key())).expect("verifies");
    assert_eq!((verified.email.as_str(), verified.grantee.as_str()), (AGENT, AGENT));
}
