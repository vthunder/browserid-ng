//! Merged one-approval agent provisioning (agent/D phase), end to end over
//! HTTP: the agent's `/agent-provision/request` carries its pubkey + handle +
//! namespace hint + warrant grant(s); the approval page calls
//! `/agent-provision/prepare` (broker assigns the holder + status indices),
//! signs the warrant(s) client-side with the user's config cert, and approves
//! via `/agent-provision/complete`; one `/agent-provision/poll` returns BOTH
//! the agent device cert and the `warrant~config_cert` grants, ready to
//! assemble a verifying 4-object presentation.

mod common;

use std::sync::Arc;

use axum_test::TestServer;
use browserid_broker::{routes, AppState, InMemorySessionStore, InMemoryUserStore};
use browserid_core::device::{
    AccessCert, AccessPresentation, AccessRequest, DeviceCert, Holder, HolderMatcher, Purpose,
    Warrant,
};
use browserid_core::{Assertion, KeyPair, PublicKey, StatusRef};
use browserid_registrar::{IssuerKeyResolver, RegistrarError};
use chrono::Duration;
use common::{create_user, MockEmailSender};
use serde_json::{json, Value};

const DOMAIN: &str = "localhost:3000";
const DELEGATOR: &str = "alice@example.com";
const AGENT: &str = "alice+poster@example.com";
const AUDIENCE: &str = "sbo+raw://avail:turing:506/";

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
    (server, MockEmailSender { sent: email_sender.sent.clone() }, keypair, store)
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
async fn merged_request_prepare_approve_single_pickup() {
    let (server, sender, idp_kp, store) = make_server();
    let session = create_user(&server, &sender, DELEGATOR, "testpassword").await;
    let sess = common::registry::api_login(&server, &session, "testpassword").await;

    // The browser's config cert covering the delegator's `+` namespace (what
    // login issuance deposits in the keystore).
    let config_kp = KeyPair::generate();
    let config_cert = DeviceCert::create(
        DOMAIN, &config_kp.public_key(), Purpose::Authorization, Holder::new("br.main").unwrap(),
        vec![DELEGATOR.to_string(), "alice+*@example.com".to_string()],
        Duration::days(90), &idp_kp, None,
    )
    .unwrap();
    common::record_config_cert(&store, DELEGATOR, &config_cert);

    // 1. The service starts pairing: pubkey + handle + namespace hint + grant.
    let device_kp = KeyPair::generate();
    let r = server
        .post("/agent-provision/request")
        .json(&json!({
            "provisioning_pubkey": { "algorithm": "Ed25519", "publicKey": device_kp.public_key().to_typed() },
            "requested_handles": { "names": ["alice+poster"] },
            "namespace": "services",
            "grants": [{ "audience": AUDIENCE, "scopes": ["action:post"] }],
            "label": "mingo poster",
        }))
        .await;
    assert_eq!(r.status_code(), 200, "request: {:?}", r.text());
    let code = r.json::<Value>()["code"].as_str().unwrap().to_string();

    // 2. The approval page's display info carries the grants + namespace.
    let info: Value = server
        .post("/agent-provision/info")
        .json(&json!({ "code": code }))
        .await
        .json();
    assert_eq!(info["namespace"], "services");
    assert_eq!(info["grants"][0]["audience"], AUDIENCE);

    // 3. Approving with grants but without `prepare` is refused: the page must
    //    sign matchers against the broker-assigned holder.
    let c = csrf(&server, &session).await;
    let r = server
        .post("/agent-provision/complete")
        .add_cookie(cookie::Cookie::new("browserid_session", session.clone()))
        .json(&json!({ "csrf": c, "code": code, "approve": true, "identity_email": DELEGATOR }))
        .await;
    assert_ne!(r.status_code(), 200, "complete without prepare must be refused");

    // 4. Prepare: the broker assigns the holder + allocates status indices.
    let prep: Value = server
        .post("/agent-provision/prepare")
        .add_cookie(cookie::Cookie::new("browserid_session", session.clone()))
        .json(&json!({ "csrf": c, "code": code, "identity_email": DELEGATOR }))
        .await
        .json();
    assert_eq!(prep["success"], true, "prepare: {prep}");
    assert_eq!(prep["agent_email"], AGENT);
    let holder = prep["holder"].as_str().unwrap().to_string();
    assert!(holder.contains('.'), "holder is `<ns-prefix>.<rand>`: {holder}");
    let status_uri = prep["status_uri"].as_str().unwrap().to_string();
    let status_idx = prep["grants"][0]["status_idx"].as_u64().expect("status idx allocated");

    // Re-prepare is idempotent for the same identity: same holder.
    let prep2: Value = server
        .post("/agent-provision/prepare")
        .add_cookie(cookie::Cookie::new("browserid_session", session.clone()))
        .json(&json!({ "csrf": c, "code": code, "identity_email": DELEGATOR }))
        .await
        .json();
    assert_eq!(prep2["holder"], holder);

    // 5. A warrant with a matcher that doesn't cover the assigned holder is
    //    refused all-or-nothing at complete.
    let foreign = Warrant::create(
        AGENT, AGENT, HolderMatcher::new("zz.other").unwrap(), AUDIENCE, vec!["action:post".into()],
        Duration::days(90), &config_kp,
        Some(StatusRef { uri: status_uri.clone(), idx: status_idx }),
    )
    .unwrap();
    let r = server
        .post("/agent-provision/complete")
        .add_cookie(cookie::Cookie::new("browserid_session", session.clone()))
        .json(&json!({ "csrf": c, "code": code, "approve": true, "identity_email": DELEGATOR,
            "warrants": [foreign.encoded()], "config_cert": config_cert.encoded() }))
        .await;
    assert_ne!(r.status_code(), 200, "foreign holder matcher must be refused");

    // 6. The page signs the warrant against the assigned holder and approves.
    // A named agent acts ON BEHALF OF its approver: grantor = the approving
    // identity, grantee = the agent (bean browserid-ng-8v6c).
    let warrant = Warrant::create(
        DELEGATOR, AGENT, HolderMatcher::new(&holder).unwrap(), AUDIENCE, vec!["action:post".into()],
        Duration::days(90), &config_kp,
        Some(StatusRef { uri: status_uri.clone(), idx: status_idx }),
    )
    .unwrap();
    let r = server
        .post("/agent-provision/complete")
        .add_cookie(cookie::Cookie::new("browserid_session", session.clone()))
        .json(&json!({ "csrf": c, "code": code, "approve": true, "identity_email": DELEGATOR,
            "warrants": [warrant.encoded()], "config_cert": config_cert.encoded() }))
        .await;
    assert_eq!(r.status_code(), 200, "complete: {:?}", r.text());

    // 7. ONE poll returns both the device cert and the warrant.
    let poll: Value = server
        .post("/agent-provision/poll")
        .json(&json!({ "code": code }))
        .await
        .json();
    assert_eq!(poll["status"], "completed", "{poll}");
    assert_eq!(poll["credential"]["identity"], AGENT);
    let device_cert_jws = poll["credential"]["device_cert"].as_str().unwrap().to_string();
    let tail = poll["grants"][0]["warrant"].as_str().unwrap().to_string();
    assert_eq!(tail, format!("{}~{}", warrant.encoded(), config_cert.encoded()));

    // The issued device cert carries the SAME holder the warrant binds to.
    let device_cert = DeviceCert::parse(&device_cert_jws).unwrap();
    assert_eq!(device_cert.holder().as_str(), holder);
    assert_eq!(device_cert.purpose(), Purpose::Authentication);

    // 8. The grant landed in the delegator's warrant registry.
    let warrants: Value = common::registry::api_get(&server, &sess, "/api/v1/warrants")
        .await
        .json();
    let w = &warrants["warrants"][0];
    assert_eq!(w["agent_email"], AGENT);
    assert_eq!(w["holder"], holder);

    // 9. Full presentation: mint an access cert with the agent device key,
    //    splice the delivered tail, verify the join.
    let access_kp = KeyPair::generate();
    let areq = AccessRequest::create(
        DOMAIN, AGENT, Holder::new(holder.clone()).unwrap(), &access_kp.public_key(), "jti-m1", &device_kp,
    )
    .unwrap();
    let minted: Value = server
        .post("/access/mint")
        .json(&json!({ "device_cert": device_cert_jws, "access_request": areq.encoded() }))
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
        .expect("merged-provisioned service presentation verifies");
    // Two roles (bean 8v6c): the ATTRIBUTED identity is the approving human,
    // the ACTOR is the agent.
    assert_eq!(verified.email, DELEGATOR);
    assert_eq!(verified.grantee, AGENT);
    assert_eq!(verified.holder.as_str(), holder);
    assert_eq!(verified.scopes, vec!["action:post".to_string()]);
}

/// A fixed "primary IdP key directory" for the primary-signed-cert path: the
/// registrar discovers `mingo.test`'s key through its issuer resolver.
struct StubResolver {
    domain: String,
    key: PublicKey,
    /// The `host=` a hosted primary's DNSSEC record names (g5qt); None for a
    /// self-serving primary.
    serving_host: Option<String>,
}
impl IssuerKeyResolver for StubResolver {
    fn resolve_issuer_key<'a>(
        &'a self,
        domain: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<browserid_core::IssuerKeys, RegistrarError>> + Send + 'a>,
    > {
        Box::pin(async move {
            if domain == self.domain {
                Ok(self.key.clone().into())
            } else {
                Err(RegistrarError::ValidationError(format!("unknown issuer '{domain}'")))
            }
        })
    }

    fn resolve_issuer<'a>(
        &'a self,
        domain: &'a str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<browserid_registrar::ResolvedIssuer, RegistrarError>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            Ok(browserid_registrar::ResolvedIssuer {
                keys: self.resolve_issuer_key(domain).await?,
                serving_host: self.serving_host.clone(),
            })
        })
    }
}

/// Primary-domain agent (issuer-consistency rule): the approval page hands
/// `complete` a PRIMARY-signed device cert carrying the prepared holder; the
/// registrar verifies it against the primary's discovered key and delivers it
/// (with the primary as the credential's IdP) instead of signing its own.
#[tokio::test]
async fn primary_signed_device_cert_is_validated_and_delivered() {
    const PRIMARY: &str = "mingo.test";
    const P_DELEGATOR: &str = "dan@mingo.test";
    const P_AGENT: &str = "dan+poster@mingo.test";

    let primary_kp = KeyPair::generate();
    let keypair = KeyPair::generate();
    let email_sender = Arc::new(MockEmailSender::new());
    let store = Arc::new(InMemoryUserStore::new());
    let mut state = AppState::new_with_arcs(
        keypair,
        DOMAIN.to_string(),
        store.clone(),
        Arc::new(InMemorySessionStore::new()),
        email_sender.clone(),
    );
    state.agent_provisioning_enabled = true;
    state.issuer_resolver_override = Some(Arc::new(StubResolver {
        domain: PRIMARY.to_string(),
        key: primary_kp.public_key(),
        serving_host: None,
    }));
    let server = TestServer::new(routes::create_router(Arc::new(state))).unwrap();
    let sender = MockEmailSender { sent: email_sender.sent.clone() };
    let session = create_user(&server, &sender, P_DELEGATOR, "testpassword").await;
    let sess = common::registry::api_login(&server, &session, "testpassword").await;

    // The user's config cert for the primary identity — issued by the PRIMARY
    // (deposited at dialog login), covering the `+` namespace.
    let config_kp = KeyPair::generate();
    let config_cert = DeviceCert::create(
        PRIMARY, &config_kp.public_key(), Purpose::Authorization, Holder::new("br.main").unwrap(),
        vec![P_DELEGATOR.to_string(), "dan+*@mingo.test".to_string()],
        Duration::days(90), &primary_kp, None,
    )
    .unwrap();
    common::record_config_cert(&store, P_DELEGATOR, &config_cert);

    let device_kp = KeyPair::generate();
    let r = server
        .post("/agent-provision/request")
        .json(&json!({
            "provisioning_pubkey": { "algorithm": "Ed25519", "publicKey": device_kp.public_key().to_typed() },
            "requested_handles": { "names": ["dan+poster"] },
            "namespace": "services",
            "grants": [{ "audience": AUDIENCE, "scopes": ["action:post"] }],
        }))
        .await;
    assert_eq!(r.status_code(), 200, "request: {:?}", r.text());
    let code = r.json::<Value>()["code"].as_str().unwrap().to_string();

    let c = csrf(&server, &session).await;
    let prep: Value = server
        .post("/agent-provision/prepare")
        .add_cookie(cookie::Cookie::new("browserid_session", session.clone()))
        .json(&json!({ "csrf": c, "code": code, "identity_email": P_DELEGATOR }))
        .await
        .json();
    assert_eq!(prep["success"], true, "prepare: {prep}");
    assert_eq!(prep["agent_email"], P_AGENT);
    let holder = prep["holder"].as_str().unwrap().to_string();
    let status_uri = prep["status_uri"].as_str().unwrap().to_string();
    let status_idx = prep["grants"][0]["status_idx"].as_u64().unwrap();

    // The primary signs a cert over the request's key + PREPARED holder,
    // naming the AGENT identity exactly: since audit 2026-11 D1 an auth
    // cert authorizes exact identities only (subaddressing is the config
    // cert's grantor rule), so the page's primary hop asks for the +tag
    // sub-identity.
    let primary_cert = DeviceCert::create(
        PRIMARY, &device_kp.public_key(), Purpose::Authentication,
        Holder::new(holder.clone()).unwrap(), vec![P_AGENT.to_string()],
        Duration::days(90), &primary_kp, None,
    )
    .unwrap();
    let warrant = Warrant::create(
        P_DELEGATOR, P_AGENT, HolderMatcher::new(&holder).unwrap(), AUDIENCE, vec!["action:post".into()],
        Duration::days(90), &config_kp,
        Some(StatusRef { uri: status_uri, idx: status_idx }),
    )
    .unwrap();

    // A cert carrying a DIFFERENT holder than prepared is refused (rule 1: the
    // broker assigned the holder; nobody swaps in another).
    let wrong_holder_cert = DeviceCert::create(
        PRIMARY, &device_kp.public_key(), Purpose::Authentication,
        Holder::new("zz.rogue").unwrap(), vec![P_AGENT.to_string()],
        Duration::days(90), &primary_kp, None,
    )
    .unwrap();
    let r = server
        .post("/agent-provision/complete")
        .add_cookie(cookie::Cookie::new("browserid_session", session.clone()))
        .json(&json!({ "csrf": c, "code": code, "approve": true, "identity_email": P_DELEGATOR,
            "warrants": [warrant.encoded()], "config_cert": config_cert.encoded(),
            "device_cert": wrong_holder_cert.encoded() }))
        .await;
    assert_ne!(r.status_code(), 200, "wrong-holder primary cert must be refused");

    // A cert signed by a key that isn't the primary's discovered key is refused.
    let rogue_kp = KeyPair::generate();
    let rogue_cert = DeviceCert::create(
        PRIMARY, &device_kp.public_key(), Purpose::Authentication,
        Holder::new(holder.clone()).unwrap(), vec![P_AGENT.to_string()],
        Duration::days(90), &rogue_kp, None,
    )
    .unwrap();
    let r = server
        .post("/agent-provision/complete")
        .add_cookie(cookie::Cookie::new("browserid_session", session.clone()))
        .json(&json!({ "csrf": c, "code": code, "approve": true, "identity_email": P_DELEGATOR,
            "warrants": [warrant.encoded()], "config_cert": config_cert.encoded(),
            "device_cert": rogue_cert.encoded() }))
        .await;
    assert_ne!(r.status_code(), 200, "rogue-signed primary cert must be refused");

    // The genuine primary cert is accepted; poll delivers it with the primary
    // as the credential's IdP.
    // A mint URL off the issuer's origin is refused.
    let r = server
        .post("/agent-provision/complete")
        .add_cookie(cookie::Cookie::new("browserid_session", session.clone()))
        .json(&json!({ "csrf": c, "code": code, "approve": true, "identity_email": P_DELEGATOR,
            "warrants": [warrant.encoded()], "config_cert": config_cert.encoded(),
            "device_cert": primary_cert.encoded(),
            "access_mint": "https://evil.test/access/mint" }))
        .await;
    assert_ne!(r.status_code(), 200, "foreign-origin access_mint must be refused");

    let r = server
        .post("/agent-provision/complete")
        .add_cookie(cookie::Cookie::new("browserid_session", session.clone()))
        .json(&json!({ "csrf": c, "code": code, "approve": true, "identity_email": P_DELEGATOR,
            "warrants": [warrant.encoded()], "config_cert": config_cert.encoded(),
            "device_cert": primary_cert.encoded(),
            "access_mint": "https://mingo.test/api/browserid/access_cert" }))
        .await;
    assert_eq!(r.status_code(), 200, "complete: {:?}", r.text());

    let poll: Value = server
        .post("/agent-provision/poll")
        .json(&json!({ "code": code }))
        .await
        .json();
    assert_eq!(poll["status"], "completed", "{poll}");
    assert_eq!(poll["credential"]["device_cert"], primary_cert.encoded());
    assert_eq!(poll["credential"]["idp"], format!("https://{PRIMARY}"));
    assert_eq!(
        poll["credential"]["access_mint"],
        "https://mingo.test/api/browserid/access_cert",
        "the agent is told the primary's discovered mint URL"
    );
    let tail = poll["grants"][0]["warrant"].as_str().unwrap().to_string();

    // The provisioned service is visible in the holder registry (account
    // "Devices & services") under its holder, labeled from the request.
    let holders: Value = common::registry::api_get(&server, &sess, "/api/v1/holders")
        .await
        .json();
    let all: Vec<Value> = holders["namespaces"].as_array().unwrap().iter()
        .flat_map(|n| n["holders"].as_array().unwrap().clone())
        .chain(holders["holders_without_namespace"].as_array().unwrap().clone())
        .collect();
    let row = all.iter().find(|h| h["holder_id"] == holder.as_str())
        .expect("provisioned holder listed in the registry");
    assert_eq!(row["identities"][0], P_AGENT);

    // The full presentation — access cert minted BY THE PRIMARY (as the agent
    // would at the primary's /access/mint) + the delivered warrant tail —
    // verifies with a single consistent issuer.
    let access_kp = KeyPair::generate();
    let access_cert = AccessCert::create(
        PRIMARY, P_AGENT, Holder::new(holder.clone()).unwrap(), &access_kp.public_key(),
        Duration::minutes(10), &primary_kp, None,
    )
    .unwrap();
    let assertion = Assertion::create(AUDIENCE, Duration::minutes(5), &access_kp).unwrap();
    let presentation = format!("{}~{}~{}", access_cert.encoded(), assertion.encoded(), tail);
    let verified = AccessPresentation::parse(&presentation)
        .unwrap()
        .verify(AUDIENCE, |iss| {
            if iss == PRIMARY { Ok(primary_kp.public_key()) } else {
                Err(browserid_core::Error::InvalidCertificate(format!("unknown issuer {iss}")))
            }
        })
        .expect("primary-rooted service presentation verifies");
    // Two roles (bean 8v6c): attributed to the human, acted by the agent.
    assert_eq!(verified.email, P_DELEGATOR);
    assert_eq!(verified.grantee, P_AGENT);
    assert_eq!(verified.holder.as_str(), holder);
}

/// Hosted-primary tenant (g5qt): the domain's DNSSEC record names a serving
/// host (`host=idp.hosted.test`), and that is where its mint actually lives —
/// so an `access_mint` on the SERVING host's origin is legitimate and must be
/// accepted, while a foreign origin is still refused. Regression for the live
/// failure "access_mint must be on the cert issuer's origin" that blocked
/// every hosted-tenant agent approval.
#[tokio::test]
async fn hosted_tenant_agent_cert_allows_the_serving_host_mint() {
    const TENANT: &str = "acme.test";
    const T_DELEGATOR: &str = "dan@acme.test";
    const T_AGENT: &str = "dan+poster@acme.test";
    const SERVING: &str = "idp.hosted.test";

    let tenant_kp = KeyPair::generate();
    let keypair = KeyPair::generate();
    let email_sender = Arc::new(MockEmailSender::new());
    let store = Arc::new(InMemoryUserStore::new());
    let mut state = AppState::new_with_arcs(
        keypair,
        DOMAIN.to_string(),
        store.clone(),
        Arc::new(InMemorySessionStore::new()),
        email_sender.clone(),
    );
    state.agent_provisioning_enabled = true;
    state.issuer_resolver_override = Some(Arc::new(StubResolver {
        domain: TENANT.to_string(),
        key: tenant_kp.public_key(),
        serving_host: Some(SERVING.to_string()),
    }));
    let server = TestServer::new(routes::create_router(Arc::new(state))).unwrap();
    let sender = MockEmailSender { sent: email_sender.sent.clone() };
    let session = create_user(&server, &sender, T_DELEGATOR, "testpassword").await;
    let _sess = common::registry::api_login(&server, &session, "testpassword").await;

    let config_kp = KeyPair::generate();
    let config_cert = DeviceCert::create(
        TENANT, &config_kp.public_key(), Purpose::Authorization, Holder::new("br.main").unwrap(),
        vec![T_DELEGATOR.to_string(), "dan+*@acme.test".to_string()],
        Duration::days(90), &tenant_kp, None,
    )
    .unwrap();
    common::record_config_cert(&store, T_DELEGATOR, &config_cert);

    let device_kp = KeyPair::generate();
    let r = server
        .post("/agent-provision/request")
        .json(&json!({
            "provisioning_pubkey": { "algorithm": "Ed25519", "publicKey": device_kp.public_key().to_typed() },
            "requested_handles": { "names": ["dan+poster"] },
            "namespace": "services",
            "grants": [{ "audience": AUDIENCE, "scopes": ["action:post"] }],
        }))
        .await;
    assert_eq!(r.status_code(), 200, "request: {:?}", r.text());
    let code = r.json::<Value>()["code"].as_str().unwrap().to_string();

    let c = csrf(&server, &session).await;
    let prep: Value = server
        .post("/agent-provision/prepare")
        .add_cookie(cookie::Cookie::new("browserid_session", session.clone()))
        .json(&json!({ "csrf": c, "code": code, "identity_email": T_DELEGATOR }))
        .await
        .json();
    assert_eq!(prep["success"], true, "prepare: {prep}");
    let holder = prep["holder"].as_str().unwrap().to_string();
    let status_uri = prep["status_uri"].as_str().unwrap().to_string();
    let status_idx = prep["grants"][0]["status_idx"].as_u64().unwrap();

    let tenant_cert = DeviceCert::create(
        TENANT, &device_kp.public_key(), Purpose::Authentication,
        Holder::new(holder.clone()).unwrap(), vec![T_AGENT.to_string()],
        Duration::days(90), &tenant_kp, None,
    )
    .unwrap();
    let warrant = Warrant::create(
        T_DELEGATOR, T_AGENT, HolderMatcher::new(&holder).unwrap(), AUDIENCE, vec!["action:post".into()],
        Duration::days(90), &config_kp,
        Some(StatusRef { uri: status_uri, idx: status_idx }),
    )
    .unwrap();

    // A foreign origin is still refused, serving host or not.
    let r = server
        .post("/agent-provision/complete")
        .add_cookie(cookie::Cookie::new("browserid_session", session.clone()))
        .json(&json!({ "csrf": c, "code": code, "approve": true, "identity_email": T_DELEGATOR,
            "warrants": [warrant.encoded()], "config_cert": config_cert.encoded(),
            "device_cert": tenant_cert.encoded(),
            "access_mint": "https://evil.test/access/mint" }))
        .await;
    assert_ne!(r.status_code(), 200, "foreign-origin access_mint must be refused");

    // The serving host's mint — where a hosted tenant actually mints — passes.
    let r = server
        .post("/agent-provision/complete")
        .add_cookie(cookie::Cookie::new("browserid_session", session.clone()))
        .json(&json!({ "csrf": c, "code": code, "approve": true, "identity_email": T_DELEGATOR,
            "warrants": [warrant.encoded()], "config_cert": config_cert.encoded(),
            "device_cert": tenant_cert.encoded(),
            "access_mint": format!("https://{SERVING}/access/mint") }))
        .await;
    assert_eq!(r.status_code(), 200, "serving-host access_mint: {:?}", r.text());

    let poll: Value = server
        .post("/agent-provision/poll")
        .json(&json!({ "code": code }))
        .await
        .json();
    assert_eq!(poll["status"], "completed", "{poll}");
    // The credential's IdP stays the issuer (the identity's authority); the
    // mint is the serving host's.
    assert_eq!(poll["credential"]["idp"], format!("https://{TENANT}"));
    assert_eq!(
        poll["credential"]["access_mint"],
        format!("https://{SERVING}/access/mint")
    );
}

/// As-you service (holder model): no requested handle → the service holds the
/// delegating identity ITSELF, isolated by its broker-assigned holder; the
/// warrant names the user, so writes stay owned by + attributed to the user.
#[tokio::test]
async fn as_you_service_provisions_under_the_users_own_identity() {
    let (server, sender, idp_kp, store) = make_server();
    let session = create_user(&server, &sender, DELEGATOR, "testpassword").await;
    let _sess = common::registry::api_login(&server, &session, "testpassword").await;

    let config_kp = KeyPair::generate();
    let config_cert = DeviceCert::create(
        DOMAIN, &config_kp.public_key(), Purpose::Authorization, Holder::new("br.main").unwrap(),
        vec![DELEGATOR.to_string()], Duration::days(90), &idp_kp, None,
    )
    .unwrap();
    common::record_config_cert(&store, DELEGATOR, &config_cert);

    let device_kp = KeyPair::generate();
    let r = server
        .post("/agent-provision/request")
        .json(&json!({
            "provisioning_pubkey": { "algorithm": "Ed25519", "publicKey": device_kp.public_key().to_typed() },
            "namespace": "services",
            "grants": [{ "audience": AUDIENCE, "scopes": ["action:post"] }],
            "label": "mingo poster",
        }))
        .await;
    assert_eq!(r.status_code(), 200, "request: {:?}", r.text());
    let code = r.json::<Value>()["code"].as_str().unwrap().to_string();

    let c = csrf(&server, &session).await;
    let prep: Value = server
        .post("/agent-provision/prepare")
        .add_cookie(cookie::Cookie::new("browserid_session", session.clone()))
        .json(&json!({ "csrf": c, "code": code, "identity_email": DELEGATOR }))
        .await
        .json();
    assert_eq!(prep["success"], true, "prepare: {prep}");
    // The service's identity IS the user's own.
    assert_eq!(prep["agent_email"], DELEGATOR);
    let holder = prep["holder"].as_str().unwrap().to_string();
    let status_uri = prep["status_uri"].as_str().unwrap().to_string();
    let status_idx = prep["grants"][0]["status_idx"].as_u64().unwrap();

    let warrant = Warrant::create(
        DELEGATOR, DELEGATOR, HolderMatcher::new(&holder).unwrap(), AUDIENCE, vec!["action:post".into()],
        Duration::days(90), &config_kp,
        Some(StatusRef { uri: status_uri, idx: status_idx }),
    )
    .unwrap();
    let r = server
        .post("/agent-provision/complete")
        .add_cookie(cookie::Cookie::new("browserid_session", session.clone()))
        .json(&json!({ "csrf": c, "code": code, "approve": true, "identity_email": DELEGATOR,
            "warrants": [warrant.encoded()], "config_cert": config_cert.encoded() }))
        .await;
    assert_eq!(r.status_code(), 200, "complete: {:?}", r.text());

    let poll: Value = server
        .post("/agent-provision/poll")
        .json(&json!({ "code": code }))
        .await
        .json();
    assert_eq!(poll["status"], "completed", "{poll}");
    assert_eq!(poll["credential"]["identity"], DELEGATOR);
    assert_eq!(poll["credential"]["access_mint"], format!("http://{DOMAIN}/access/mint"));
    let device_cert = DeviceCert::parse(poll["credential"]["device_cert"].as_str().unwrap()).unwrap();
    assert_eq!(device_cert.holder().as_str(), holder);
    let tail = poll["grants"][0]["warrant"].as_str().unwrap().to_string();

    // Full presentation attributes to the USER (owner=you), on the service holder.
    let access_kp = KeyPair::generate();
    let areq = AccessRequest::create(
        DOMAIN, DELEGATOR, Holder::new(holder.clone()).unwrap(), &access_kp.public_key(), "jti-s1", &device_kp,
    )
    .unwrap();
    let minted: Value = server
        .post("/access/mint")
        .json(&json!({ "device_cert": poll["credential"]["device_cert"], "access_request": areq.encoded() }))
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
        .expect("as-you service presentation verifies");
    assert_eq!(verified.email, DELEGATOR);
    assert_eq!(verified.holder.as_str(), holder);
}

/// A grant-less request keeps today's shape: no prepare needed, `complete`
/// assigns the holder itself, poll delivers just the credential.
#[tokio::test]
async fn grantless_request_still_completes_without_prepare() {
    let (server, sender, _idp_kp, _store) = make_server();
    let session = create_user(&server, &sender, DELEGATOR, "testpassword").await;
    let _sess = common::registry::api_login(&server, &session, "testpassword").await;

    let device_kp = KeyPair::generate();
    let r = server
        .post("/agent-provision/request")
        .json(&json!({
            "provisioning_pubkey": { "algorithm": "Ed25519", "publicKey": device_kp.public_key().to_typed() },
            "requested_handles": { "names": ["alice+bot"] },
        }))
        .await;
    assert_eq!(r.status_code(), 200, "request: {:?}", r.text());
    let code = r.json::<Value>()["code"].as_str().unwrap().to_string();

    let c = csrf(&server, &session).await;
    let r = server
        .post("/agent-provision/complete")
        .add_cookie(cookie::Cookie::new("browserid_session", session.clone()))
        .json(&json!({ "csrf": c, "code": code, "approve": true, "identity_email": DELEGATOR }))
        .await;
    assert_eq!(r.status_code(), 200, "complete: {:?}", r.text());

    let poll: Value = server
        .post("/agent-provision/poll")
        .json(&json!({ "code": code }))
        .await
        .json();
    assert_eq!(poll["status"], "completed", "{poll}");
    assert_eq!(poll["grants"].as_array().map(|g| g.len()), Some(0));
    let device_cert = DeviceCert::parse(poll["credential"]["device_cert"].as_str().unwrap()).unwrap();
    // Default namespace: the holder sits under the user's `agents` prefix.
    assert!(device_cert.holder().as_str().contains('.'));
}

/// The approving USER chooses how the agent acts, overriding the request:
/// `identity_mode: "self"` turns a handle-suggesting request into an as-you
/// agent; `identity_mode: "handle"` names a handle-less request.
#[tokio::test]
async fn user_chosen_identity_mode_overrides_the_request() {
    let (server, sender, _idp, _store) = make_server();
    let session = create_user(&server, &sender, DELEGATOR, "testpassword").await;
    let _sess = common::registry::api_login(&server, &session, "testpassword").await;
    let c = csrf(&server, &session).await;

    // Request SUGGESTS a handle; the user chooses "as me".
    let kp1 = KeyPair::generate();
    let r = server
        .post("/agent-provision/request")
        .json(&json!({
            "provisioning_pubkey": { "algorithm": "Ed25519", "publicKey": kp1.public_key().to_typed() },
            "requested_handles": { "names": ["alice+suggested"] },
        }))
        .await;
    let code1 = r.json::<Value>()["code"].as_str().unwrap().to_string();
    let r = server
        .post("/agent-provision/complete")
        .add_cookie(cookie::Cookie::new("browserid_session", session.clone()))
        .json(&json!({ "csrf": c, "code": code1, "approve": true,
            "identity_email": DELEGATOR, "identity_mode": "self" }))
        .await;
    assert_eq!(r.status_code(), 200, "self-override complete: {:?}", r.text());
    let poll: Value = server.post("/agent-provision/poll").json(&json!({ "code": code1 })).await.json();
    assert_eq!(poll["credential"]["identity"], DELEGATOR, "self overrides the suggestion");

    // Request suggests NOTHING; the user picks a handle.
    let kp2 = KeyPair::generate();
    let r = server
        .post("/agent-provision/request")
        .json(&json!({
            "provisioning_pubkey": { "algorithm": "Ed25519", "publicKey": kp2.public_key().to_typed() },
        }))
        .await;
    let code2 = r.json::<Value>()["code"].as_str().unwrap().to_string();
    let r = server
        .post("/agent-provision/complete")
        .add_cookie(cookie::Cookie::new("browserid_session", session.clone()))
        .json(&json!({ "csrf": c, "code": code2, "approve": true,
            "identity_email": DELEGATOR, "identity_mode": "handle", "handle": "alice+picked" }))
        .await;
    assert_eq!(r.status_code(), 200, "handle-pick complete: {:?}", r.text());
    let poll: Value = server.post("/agent-provision/poll").json(&json!({ "code": code2 })).await.json();
    assert_eq!(poll["credential"]["identity"], "alice+picked@example.com");

    // "handle" mode without a handle is refused.
    let kp3 = KeyPair::generate();
    let r = server
        .post("/agent-provision/request")
        .json(&json!({
            "provisioning_pubkey": { "algorithm": "Ed25519", "publicKey": kp3.public_key().to_typed() },
        }))
        .await;
    let code3 = r.json::<Value>()["code"].as_str().unwrap().to_string();
    let r = server
        .post("/agent-provision/complete")
        .add_cookie(cookie::Cookie::new("browserid_session", session.clone()))
        .json(&json!({ "csrf": c, "code": code3, "approve": true,
            "identity_email": DELEGATOR, "identity_mode": "handle" }))
        .await;
    assert_ne!(r.status_code(), 200, "handle mode without a handle must be refused");
}

/// Delegated (model-A) provisioning: the approver authorizes a DISTINCT foreign
/// grantee (a service minted by its own IdP, which the approver does not own) to
/// act on their behalf. The registrar issues NO cert — it validates + records
/// the grantor-signed warrant and the poll delivers only `warrant~config`.
#[tokio::test]
async fn delegated_foreign_grantee_is_warrant_only() {
    let (server, sender, idp_kp, store) = make_server();
    let session = create_user(&server, &sender, DELEGATOR, "testpassword").await;
    let _sess = common::registry::api_login(&server, &session, "testpassword").await;

    // The approver's config cert (covers their identity).
    let config_kp = KeyPair::generate();
    let config_cert = DeviceCert::create(
        DOMAIN, &config_kp.public_key(), Purpose::Authorization, Holder::new("br.main").unwrap(),
        vec![DELEGATOR.to_string()], Duration::days(90), &idp_kp, None,
    )
    .unwrap();
    common::record_config_cert(&store, DELEGATOR, &config_cert);

    // The foreign service names ITSELF as grantee + supplies its own holder
    // (minted by its issuer, mingo.place). It pins the grantor to the approver.
    const GRANTEE: &str = "mingo-poster@mingo.place";
    const GRANTEE_HOLDER: &str = "svc.poster1";
    let device_kp = KeyPair::generate(); // unused for a foreign grantee (no cert minted)
    let r = server
        .post("/agent-provision/request")
        .json(&json!({
            "provisioning_pubkey": { "algorithm": "Ed25519", "publicKey": device_kp.public_key().to_typed() },
            "grantor": DELEGATOR,
            "grantee": GRANTEE,
            "grantee_holder": GRANTEE_HOLDER,
            "grants": [{ "audience": AUDIENCE, "scopes": ["action:post"] }],
            "label": "mingo poster",
        }))
        .await;
    assert_eq!(r.status_code(), 200, "request: {:?}", r.text());
    let code = r.json::<Value>()["code"].as_str().unwrap().to_string();

    // info surfaces the pinned grantor/grantee.
    let info: Value = server.post("/agent-provision/info").json(&json!({ "code": code })).await.json();
    assert_eq!(info["grantee"], GRANTEE);
    assert_eq!(info["grantor"], DELEGATOR);

    let c = csrf(&server, &session).await;

    // prepare: agent_email is the foreign grantee; holder is the SUPPLIED one
    // (not broker-assigned).
    let prep: Value = server
        .post("/agent-provision/prepare")
        .add_cookie(cookie::Cookie::new("browserid_session", session.clone()))
        .json(&json!({ "csrf": c, "code": code, "identity_email": DELEGATOR }))
        .await
        .json();
    assert_eq!(prep["success"], true, "prepare: {prep}");
    assert_eq!(prep["agent_email"], GRANTEE);
    assert_eq!(prep["holder"], GRANTEE_HOLDER);
    let status_uri = prep["status_uri"].as_str().unwrap().to_string();
    let status_idx = prep["grants"][0]["status_idx"].as_u64().unwrap();

    // The approver signs a DELEGATED warrant: grantor=self, grantee=the service.
    let warrant = Warrant::create(
        DELEGATOR, GRANTEE, HolderMatcher::new(GRANTEE_HOLDER).unwrap(), AUDIENCE,
        vec!["action:post".into()], Duration::days(90), &config_kp,
        Some(StatusRef { uri: status_uri, idx: status_idx }),
    )
    .unwrap();
    let r = server
        .post("/agent-provision/complete")
        .add_cookie(cookie::Cookie::new("browserid_session", session.clone()))
        .json(&json!({ "csrf": c, "code": code, "approve": true, "identity_email": DELEGATOR,
            "warrants": [warrant.encoded()], "config_cert": config_cert.encoded() }))
        .await;
    assert_eq!(r.status_code(), 200, "delegated complete: {:?}", r.text());

    // poll delivers ONLY the warrant~config tail — no device cert (the grantee
    // holds its own).
    let poll: Value = server.post("/agent-provision/poll").json(&json!({ "code": code })).await.json();
    assert_eq!(poll["status"], "completed", "{poll}");
    assert!(poll["credential"]["device_cert"].is_null(), "no cert for a foreign grantee: {poll}");
    let tail = poll["grants"][0]["warrant"].as_str().unwrap();
    assert_eq!(tail, format!("{}~{}", warrant.encoded(), config_cert.encoded()));

    // A warrant naming a DIFFERENT grantee than pinned is refused.
    let (server2, sender2, idp2, store2) = make_server();
    let s2 = create_user(&server2, &sender2, DELEGATOR, "testpassword").await;
    let cfg2 = DeviceCert::create(
        DOMAIN, &config_kp.public_key(), Purpose::Authorization, Holder::new("br.main").unwrap(),
        vec![DELEGATOR.to_string()], Duration::days(90), &idp2, None,
    ).unwrap();
    common::record_config_cert(&store2, DELEGATOR, &cfg2);
    let r = server2.post("/agent-provision/request").json(&json!({
        "provisioning_pubkey": { "algorithm": "Ed25519", "publicKey": device_kp.public_key().to_typed() },
        "grantor": DELEGATOR, "grantee": GRANTEE, "grantee_holder": GRANTEE_HOLDER,
        "grants": [{ "audience": AUDIENCE, "scopes": ["action:post"] }],
    })).await;
    let code2 = r.json::<Value>()["code"].as_str().unwrap().to_string();
    let c2 = csrf(&server2, &s2).await;
    server2.post("/agent-provision/prepare").add_cookie(cookie::Cookie::new("browserid_session", s2.clone()))
        .json(&json!({ "csrf": c2, "code": code2, "identity_email": DELEGATOR })).await;
    let wrong = Warrant::create(
        DELEGATOR, "someone-else@mingo.place", HolderMatcher::new(GRANTEE_HOLDER).unwrap(), AUDIENCE,
        vec!["action:post".into()], Duration::days(90), &config_kp, None,
    ).unwrap();
    let r = server2.post("/agent-provision/complete").add_cookie(cookie::Cookie::new("browserid_session", s2))
        .json(&json!({ "csrf": c2, "code": code2, "approve": true, "identity_email": DELEGATOR,
            "warrants": [wrong.encoded()], "config_cert": cfg2.encoded() })).await;
    assert_ne!(r.status_code(), 200, "warrant grantee != pinned grantee must be refused");
}
