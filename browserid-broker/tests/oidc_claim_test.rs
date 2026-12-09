//! The OIDC claim ceremony end-to-end (browserid-ng-qer8): a Google-hosted
//! mailbox is claimed by signing in with Google instead of a mailed code.
//! A mock Google (token endpoint + JWKS) runs on a local listener and mints
//! real RS256 ID tokens with a throwaway RSA key, so the broker's callback
//! leg — code exchange, JWKS fetch, ID-token verification, session attach —
//! runs exactly as in production.

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::routing::{get, post};
use axum::{Json, Router};
use browserid_broker::authority::AuthorityChecker;
use browserid_broker::oidc::{OidcProvider, OidcRuntime, GOOGLE_ISSUER};
use browserid_broker::store::ProofMethod;
use browserid_broker::UserStore;
use common::{create_test_context_customized, create_user, TestContext};
use serde_json::{json, Value};

// The same throwaway RSA test key as src/oidc/tests.rs (integration tests
// cannot reach cfg(test) items).
const TEST_KID: &str = "test-kid-1";
const TEST_N: &str = "k9MkcSs6W_CoUQbpXsP1MXq_cx_TwdP8-gnaNl4kQnMzTRK4IJdvgD2u1aAXhKdbV1MtJKU0ZqyWwFxc2mbHEkmNVMsBTPUVVk6iZGhcchTNOpPlw2wFN_NWWt_rnEpGjtzagUaFr_UF5KfkbIUa5xJZaG661P3yGmUDMQhWDBBJ0EEmtB0xbfi9Xzss0B7RCYTf_ejQzut3w_tQcP1ax378Ki3qJFqJjJqfUHAvPWSyT9QqttS89hgayCOXl8qPVb9H_R8qZdbTj1-ZnBYz2ayUmKzKYErMmFgim97Ib-Mahpjqq_SIH9LTWQTqeT1bIVYsnfeqULnzWLraags60Q";
const TEST_E: &str = "AQAB";
const TEST_PRIVATE_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCT0yRxKzpb8KhR
Bulew/Uxer9zH9PB0/z6Cdo2XiRCczNNErggl2+APa7VoBeEp1tXUy0kpTRmrJbA
XFzaZscSSY1UywFM9RVWTqJkaFxyFM06k+XDbAU381Za3+ucSkaO3NqBRoWv9QXk
p+RshRrnEllobrrU/fIaZQMxCFYMEEnQQSa0HTFt+L1fOyzQHtEJhN/96NDO63fD
+1Bw/VrHfvwqLeokWomMmp9QcC89ZLJP1Cq21Lz2GBrII5eXyo9Vv0f9Hypl1tOP
X5mcFjPZrJSYrMpgSsyYWCKb3shv4xqGmOqr9Igf0tNZBOp5PVshViyd96pQufNY
utpqCzrRAgMBAAECggEANefAeb48PUuwbT+6eTK3JnBvARHBnARsU1elab8BtPOi
aQAjAcuHPvn/V+pVuSt4LQtpQlw2FBzqqkHkIEZrYJlOvvV6R3B18++f20KNN5Kr
VimZlx48du829dOC7Q7O1Qjna03msUgF+qBYtVQCf/HahbEfU005bHOaatZx3lrC
TGyZTPGaE2KPQNrjD/XngeZwydJo18jujcccK2UgrG41CN6qk9bnvbbVGSU20W6K
om4c5QLqj4V2OYEXm6P9d8VSTobtShJCVCrZSEC3YjpFD6BcXVHjxnkBeLLOQ+iA
3S2ahE5KgiJbKXnEqZwKVvFiZ1zQPSdFgnzjoMFY4wKBgQDHWVqObBcx5/I60J3O
kxwdFxPN8TBmQz8QrGOeqkRr7PquWY7OFN3fNCOOOe1Wk9npCLKn1WYhrK5eoa+N
zkD2lK6C9iyZyMYmoLpexlblHtpZiQC/+OJIa5EZTt/zUQBTejdBtPL3uRZVrFdR
0oQ8fnKDsTs39y6m2JXOsoxHQwKBgQC91WXCdDNc9XXpuZhRfMNhI+eeK47aG9JM
Sz5xYDdkdwv3UKCdfj+5YkbHebuVKiKuZt4pYBpmJpUzlWunqGNkK/JJs6zvB2Li
tmJfIaGCv2jeuwLFK6jXNdC8kvfpt6xTX4tRGHYukde7z6SJsB2HY4lLmtMg0OQ0
2IOhl30iWwKBgBSFFBc49SJD9+Ep/DR5XBl6eKVoQE0meuVieVapvCVH3X345gQ8
jaIeIdLQD6gry/B63rj79Gle9wvypLl6E6HOKDB+2pRx4EO1o7mBvQwUovE4cwVP
vyspN2RdhBvtqJTvLaTr1V6+hJgJB2v6uXXopiz8H1ZhcUHnZXRDWME1AoGBALZ2
9H2pFWmnofPK6eaBZobrbQjyUzfAAC5HMLjnQ7b0WnMYc5mOLRAyr1ey4aPpwTYj
OC1K63T+ZvETEUwwpYA2YYeIBZQnZFwH9Jv+BnFXLCTSWkJMydg6KO3o0hQ68I+e
yZlkSsxOcK9cUYnq1yc4fFJIeeEUCBXnevaKVsP7AoGBAKNK6JaY9cLGDtopkAC7
59Nh5WHnxjm+V/DsxjK4a/fiZ5BXZM1BBGVVP+DZ5HVJV+a3a9zqwC0a3SF7m+YA
4jGU4+EOM1K43lsOWEyvcqGHdgtQrCsrcACETFGf1VTRVPRd93xG6KkyymVwV1vI
hsJX71r6EqXNoyjpb6m9XfTc
-----END PRIVATE KEY-----";

const CLIENT_ID: &str = "test-client.apps.googleusercontent.com";

fn mint(claims: &Value) -> String {
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some(TEST_KID.into());
    let key = jsonwebtoken::EncodingKey::from_rsa_pem(TEST_PRIVATE_PEM.as_bytes()).unwrap();
    jsonwebtoken::encode(&header, claims, &key).unwrap()
}

fn base_claims(email: &str, nonce: &str, sub: &str) -> Value {
    json!({
        "iss": GOOGLE_ISSUER,
        "aud": CLIENT_ID,
        "exp": (chrono::Utc::now().timestamp() + 300),
        "iat": chrono::Utc::now().timestamp(),
        "sub": sub,
        "email": email,
        "email_verified": true,
        "nonce": nonce,
    })
}

/// A stand-in Google: the token endpoint returns whatever ID token the test
/// staged in `next_claims`; the JWKS endpoint serves the test key.
struct MockGoogle {
    base: String,
    next_claims: Arc<Mutex<Option<Value>>>,
}

impl MockGoogle {
    /// Stage the ID token the next token-exchange will return.
    fn respond_with(&self, claims: Value) {
        *self.next_claims.lock().unwrap() = Some(claims);
    }
}

async fn start_mock_google() -> MockGoogle {
    let next_claims: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let for_token = next_claims.clone();
    let app = Router::new()
        .route(
            "/token",
            post(move || {
                let next = for_token.clone();
                async move {
                    let claims = next
                        .lock()
                        .unwrap()
                        .clone()
                        .expect("test staged no claims before the token exchange");
                    Json(json!({
                        "id_token": mint(&claims),
                        "access_token": "unused",
                        "token_type": "Bearer",
                    }))
                }
            }),
        )
        .route(
            "/jwks",
            get(|| async {
                Json(json!({
                    "keys": [{ "kid": TEST_KID, "kty": "RSA", "alg": "RS256",
                               "n": TEST_N, "e": TEST_E }]
                }))
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    MockGoogle { base, next_claims }
}

/// Broker configured for OIDC against the mock Google, with a fixed
/// authority map: `gmail.com` (consumer), `acme.test` (Workspace via Google
/// MX), `plain.test` (ordinary mail domain).
async fn oidc_context() -> (TestContext, MockGoogle) {
    let mock = start_mock_google().await;
    let provider = OidcProvider {
        name: "google",
        issuer: GOOGLE_ISSUER.to_string(),
        auth_endpoint: format!("{}/auth", mock.base),
        token_endpoint: format!("{}/token", mock.base),
        jwks_uri: format!("{}/jwks", mock.base),
        client_id: CLIENT_ID.to_string(),
        client_secret: "sekrit".to_string(),
    };
    let ctx = create_test_context_customized(|state| {
        state.oidc = Some(OidcRuntime::new(provider));
        state.authority = AuthorityChecker::fixed_with_mx_hosts(
            HashMap::new(),
            HashMap::from([
                ("gmail.com".to_string(), Some("aspmx.l.google.com".to_string())),
                ("acme.test".to_string(), Some("aspmx.l.google.com".to_string())),
                ("plain.test".to_string(), Some("mx.plain.test".to_string())),
            ]),
            None,
        );
    });
    (ctx, mock)
}

/// A password account holding `email` as a mail-proven address, as accounts
/// made before Google sign-in covered the domain are. (A mailed code is
/// refused for a gmail address once Google sign-in is on.)
fn mail_proven_account(ctx: &TestContext, email: &str, pass: &str) -> browserid_broker::store::UserId {
    let hash = browserid_broker::crypto::hash_password(pass).unwrap();
    let uid = ctx.user_store.create_user(&hash).unwrap();
    ctx.user_store.add_email(uid, email, true).unwrap();
    uid
}

/// Begin the claim: GET /oidc/claim, then pull the `state`/`nonce` the
/// broker put in the Google authorization URL, plus the flow-binding cookie.
async fn begin_claim(
    ctx: &TestContext,
    email: &str,
) -> (String, String, cookie::Cookie<'static>) {
    let resp = ctx
        .server
        .get(&format!("/oidc/claim?email={email}"))
        .await;
    assert_eq!(resp.status_code(), 303, "claim leg should redirect to Google");
    let loc = resp.headers().get("location").unwrap().to_str().unwrap().to_string();
    let url = reqwest::Url::parse(&loc).expect("auth URL parses");
    let q: HashMap<String, String> = url.query_pairs().into_owned().collect();
    let flow_cookie = resp
        .maybe_cookie("browserid_oidc_flow")
        .expect("claim leg sets the flow cookie");
    (q["state"].clone(), q["nonce"].clone(), flow_cookie)
}

fn location_of(resp: &axum_test::TestResponse) -> String {
    resp.headers().get("location").unwrap().to_str().unwrap().to_string()
}

#[tokio::test]
async fn address_info_advertises_the_google_ceremony() {
    let (ctx, _mock) = oidc_context().await;

    // Consumer Gmail and a Workspace domain (Google MX) get the OIDC
    // ceremony and this broker's claim URL.
    for email in ["dan@gmail.com", "dan@acme.test"] {
        let body: Value = ctx
            .server
            .get(&format!("/wsapi/address_info?email={email}"))
            .await
            .json();
        assert_eq!(body["type"], "secondary");
        assert_eq!(body["proof"], "oidc", "{email} should get the oidc ceremony");
        assert_eq!(body["claim"], "http://localhost:3000/oidc/claim");
    }

    // An ordinary mail domain keeps the SMTP loop.
    let body: Value = ctx
        .server
        .get("/wsapi/address_info?email=dan@plain.test")
        .await
        .json();
    assert_eq!(body["proof"], "smtp");
    assert!(body.get("claim").is_none());
}

#[tokio::test]
async fn unconfigured_broker_never_advertises_or_serves_oidc() {
    // Same authority map, but no OidcRuntime: gmail reads as plain SMTP and
    // the claim route refuses.
    let ctx = create_test_context_customized(|state| {
        state.authority = AuthorityChecker::fixed_with_mx_hosts(
            HashMap::new(),
            HashMap::from([("gmail.com".to_string(), Some("aspmx.l.google.com".to_string()))]),
            None,
        );
    });
    let body: Value = ctx
        .server
        .get("/wsapi/address_info?email=dan@gmail.com")
        .await
        .json();
    assert_eq!(body["proof"], "smtp");

    let resp = ctx.server.get("/oidc/claim?email=dan@gmail.com").await;
    assert_eq!(resp.status_code(), 400);
}

#[tokio::test]
async fn cold_claim_attaches_the_identity_and_signs_in() {
    let (ctx, mock) = oidc_context().await;

    // A new address claimed with dots: the identity has them dropped.
    let (state_tok, nonce, flow_cookie) = begin_claim(&ctx, "d.a.n@gmail.com").await;
    mock.respond_with(base_claims("dan@gmail.com", &nonce, "google-sub-1"));

    let resp = ctx
        .server
        .get(&format!("/oidc/callback?code=c0de&state={state_tok}"))
        .add_cookie(flow_cookie)
        .await;
    assert_eq!(resp.status_code(), 303);
    let loc = location_of(&resp);
    assert!(
        loc.starts_with("/dialog/dialog.html?resume=oidc_claim#"),
        "callback lands on the dialog resume page: {loc}"
    );
    assert!(loc.contains("status=ok"), "expected ok, got: {loc}");
    assert!(loc.contains("email=dan@gmail.com"), "normalized email in fragment: {loc}");

    // A cold claim ends signed in.
    resp.maybe_cookie("browserid_session")
        .expect("cold claim sets a session cookie");

    // The identity is attached, verified, and OIDC-proven by <iss>#<sub>.
    let rec = ctx.user_store.get_email("dan@gmail.com").unwrap().unwrap();
    assert!(rec.verified);
    assert_eq!(rec.proof, ProofMethod::Oidc);
    assert_eq!(
        rec.proof_subject.as_deref(),
        Some(format!("{GOOGLE_ISSUER}#google-sub-1").as_str())
    );
}

#[tokio::test]
async fn cold_reclaim_follows_the_google_account_not_the_address() {
    let (ctx, mock) = oidc_context().await;

    // First claim.
    let (st1, n1, c1) = begin_claim(&ctx, "dan@gmail.com").await;
    mock.respond_with(base_claims("dan@gmail.com", &n1, "google-sub-1"));
    ctx.server
        .get(&format!("/oidc/callback?code=c&state={st1}"))
        .add_cookie(c1)
        .await;
    let first_owner = ctx.user_store.get_email("dan@gmail.com").unwrap().unwrap().user_id;

    // Same Google account proves it again cold: same broker account.
    let (st2, n2, c2) = begin_claim(&ctx, "dan@gmail.com").await;
    mock.respond_with(base_claims("dan@gmail.com", &n2, "google-sub-1"));
    ctx.server
        .get(&format!("/oidc/callback?code=c&state={st2}"))
        .add_cookie(c2)
        .await;
    assert_eq!(
        ctx.user_store.get_email("dan@gmail.com").unwrap().unwrap().user_id,
        first_owner
    );

    // A DIFFERENT Google account proving the same address is the identifier
    // changing hands: the identity moves to a fresh account instead of
    // inheriting the old one.
    let (st3, n3, c3) = begin_claim(&ctx, "dan@gmail.com").await;
    mock.respond_with(base_claims("dan@gmail.com", &n3, "google-sub-OTHER"));
    let resp = ctx
        .server
        .get(&format!("/oidc/callback?code=c&state={st3}"))
        .add_cookie(c3)
        .await;
    assert!(location_of(&resp).contains("status=ok"));
    let rec = ctx.user_store.get_email("dan@gmail.com").unwrap().unwrap();
    assert_ne!(rec.user_id, first_owner, "reassigned mailbox must not inherit the old account");
    assert_eq!(
        rec.proof_subject.as_deref(),
        Some(format!("{GOOGLE_ISSUER}#google-sub-OTHER").as_str())
    );
}

/// The login-CSRF guard: a callback URL forwarded to a browser that did not
/// begin the flow (no flow cookie) must not attach anything.
#[tokio::test]
async fn callback_requires_the_flow_binding_cookie() {
    let (ctx, mock) = oidc_context().await;

    let (state_tok, nonce, _flow_cookie) = begin_claim(&ctx, "dan@gmail.com").await;
    mock.respond_with(base_claims("dan@gmail.com", &nonce, "google-sub-1"));

    // No flow cookie rides along.
    let resp = ctx
        .server
        .get(&format!("/oidc/callback?code=c0de&state={state_tok}"))
        .await;
    let loc = location_of(&resp);
    assert!(loc.contains("oidc_error="), "expected an error redirect: {loc}");
    assert!(resp.maybe_cookie("browserid_session").is_none());
    assert!(ctx.user_store.get_email("dan@gmail.com").unwrap().is_none());
}

#[tokio::test]
async fn the_state_token_is_single_use() {
    let (ctx, mock) = oidc_context().await;

    let (state_tok, nonce, flow_cookie) = begin_claim(&ctx, "dan@gmail.com").await;
    mock.respond_with(base_claims("dan@gmail.com", &nonce, "google-sub-1"));

    let first = ctx
        .server
        .get(&format!("/oidc/callback?code=c&state={state_tok}"))
        .add_cookie(flow_cookie.clone())
        .await;
    assert!(location_of(&first).contains("status=ok"));

    // Replaying the same callback finds no flow.
    let replay = ctx
        .server
        .get(&format!("/oidc/callback?code=c&state={state_tok}"))
        .add_cookie(flow_cookie)
        .await;
    assert!(location_of(&replay).contains("oidc_error="));
}

#[tokio::test]
async fn the_token_email_must_match_the_claim() {
    let (ctx, mock) = oidc_context().await;

    let (state_tok, nonce, flow_cookie) = begin_claim(&ctx, "dan@gmail.com").await;
    // The user signed in to Google as someone else.
    mock.respond_with(base_claims("mallory@gmail.com", &nonce, "google-sub-m"));

    let resp = ctx
        .server
        .get(&format!("/oidc/callback?code=c&state={state_tok}"))
        .add_cookie(flow_cookie)
        .await;
    assert!(location_of(&resp).contains("oidc_error="));
    assert!(ctx.user_store.get_email("dan@gmail.com").unwrap().is_none());
    assert!(ctx.user_store.get_email("mallory@gmail.com").unwrap().is_none());
}

#[tokio::test]
async fn workspace_claims_require_the_hosted_domain() {
    let (ctx, mock) = oidc_context().await;

    // hd matches the Workspace domain: attaches.
    let (st1, n1, c1) = begin_claim(&ctx, "dan@acme.test").await;
    let mut good = base_claims("dan@acme.test", &n1, "ws-sub-1");
    good["hd"] = json!("acme.test");
    mock.respond_with(good);
    let resp = ctx
        .server
        .get(&format!("/oidc/callback?code=c&state={st1}"))
        .add_cookie(c1)
        .await;
    assert!(location_of(&resp).contains("status=ok"));
    assert!(ctx.user_store.get_email("dan@acme.test").unwrap().is_some());

    // Missing hd (a consumer account with a matching email string) must not
    // claim a Workspace address.
    let (st2, n2, c2) = begin_claim(&ctx, "eve@acme.test").await;
    mock.respond_with(base_claims("eve@acme.test", &n2, "ws-sub-2"));
    let resp = ctx
        .server
        .get(&format!("/oidc/callback?code=c&state={st2}"))
        .add_cookie(c2)
        .await;
    assert!(location_of(&resp).contains("oidc_error="));
    assert!(ctx.user_store.get_email("eve@acme.test").unwrap().is_none());
}

#[tokio::test]
async fn claim_refuses_ineligible_domains_and_agent_shaped_locals() {
    let (ctx, _mock) = oidc_context().await;

    // Not Google-hosted mail.
    let resp = ctx.server.get("/oidc/claim?email=dan@plain.test").await;
    assert_eq!(resp.status_code(), 400);

    // A Workspace local part containing `+` could impersonate an agent
    // sub-identity (`<label>+<tag>`); refused. (Consumer Gmail is fine —
    // normalization strips the tag before it can collide.)
    let resp = ctx.server.get("/oidc/claim?email=dan%2Bagent@acme.test").await;
    assert_eq!(resp.status_code(), 400);
    let resp = ctx.server.get("/oidc/claim?email=dan%2Btag@gmail.com").await;
    assert_eq!(resp.status_code(), 303);
}

#[tokio::test]
async fn signed_in_claim_attaches_to_the_session_account() {
    let (ctx, mock) = oidc_context().await;

    // An existing password account (plain.test stays SMTP-provable).
    let session = create_user(&ctx.server, &ctx.email_sender, "me@plain.test", "password123").await;
    let me = ctx.user_store.get_email("me@plain.test").unwrap().unwrap().user_id;

    // Claim a Gmail identity while signed in: the claim leg sees the session
    // and the callback attaches to it.
    let resp = ctx
        .server
        .get("/oidc/claim?email=me@gmail.com")
        .add_cookie(cookie::Cookie::new("browserid_session", session.clone()))
        .await;
    assert_eq!(resp.status_code(), 303);
    let loc = location_of(&resp);
    let url = reqwest::Url::parse(&loc).unwrap();
    let q: HashMap<String, String> = url.query_pairs().into_owned().collect();
    let flow_cookie = resp.maybe_cookie("browserid_oidc_flow").unwrap();

    mock.respond_with(base_claims("me@gmail.com", &q["nonce"], "google-sub-me"));
    let resp = ctx
        .server
        .get(&format!("/oidc/callback?code=c&state={}", q["state"]))
        .add_cookie(flow_cookie)
        .add_cookie(cookie::Cookie::new("browserid_session", session))
        .await;
    assert!(location_of(&resp).contains("status=ok"));

    let rec = ctx.user_store.get_email("me@gmail.com").unwrap().unwrap();
    assert_eq!(rec.user_id, me, "attaches to the signed-in account");
    assert_eq!(rec.proof, ProofMethod::Oidc);
}

// --- kts0: the reclaim table under the provenance epic ----------------------

/// A Google sign-in shows control of the mailbox, as a mailed code does. On
/// a password account whose rule one proof does not meet (two addresses),
/// it proves the address and certs for that address are issued; the session
/// it opens is an identity session, which gives nothing for a sibling and no
/// enrolment token. Adding the browser to the account is the registry's.
#[tokio::test]
async fn cold_claim_short_of_the_account_rule_issues_for_the_address_only() {
    let (ctx, mock) = oidc_context().await;
    let owner = mail_proven_account(&ctx, "dan@gmail.com", "password123");
    ctx.user_store.add_email(owner, "dan@plain.test", true).unwrap();

    let (st, nonce, flow) = begin_claim(&ctx, "dan@gmail.com").await;
    mock.respond_with(base_claims("dan@gmail.com", &nonce, "google-sub-1"));
    let resp = ctx
        .server
        .get(&format!("/oidc/callback?code=c&state={st}"))
        .add_cookie(flow)
        .await;
    assert!(location_of(&resp).contains("status=ok"), "{}", location_of(&resp));

    // Same account; the address is now Google-proved.
    let rec = ctx.user_store.get_email("dan@gmail.com").unwrap().unwrap();
    assert_eq!(rec.user_id, owner);
    assert_eq!(rec.proof, ProofMethod::Oidc);

    let session = resp.cookie("browserid_session").value().to_string();
    let issue = |email: &'static str| {
        let (server, session) = (&ctx.server, session.clone());
        async move {
            let csrf = common::get_csrf(server, &session).await;
            server
                .post("/device/issue")
                .add_cookie(cookie::Cookie::new("browserid_session", session))
                .json(&json!({
                    "csrf": csrf, "email": email, "want_login": true,
                    "device_pubkey": browserid_core::KeyPair::generate().public_key().to_typed(),
                    "config_pubkey": browserid_core::KeyPair::generate().public_key().to_typed(),
                }))
                .await
        }
    };
    let r = issue("dan@plain.test").await;
    assert_eq!(r.status_code(), 403, "nothing for a sibling: {}", r.text());
    let r = issue("dan@gmail.com").await;
    assert_eq!(r.status_code(), 200, "{}", r.text());
    let body: Value = r.json();
    assert!(body.get("login").is_none() || body["login"].is_null(), "no enrolment token: {body}");
    let cert = browserid_core::device::DeviceCert::parse(body["device_cert"].as_str().unwrap()).unwrap();
    assert_eq!(cert.claims().exp - cert.claims().iat, 24 * 3600, "a day, for a browser not on the account");

    // "Forgot your password?" starts from the Google sign-in just made, and
    // waits for the account's other address like any reset.
    let csrf = common::get_csrf(&ctx.server, &session).await;
    let r = ctx
        .server
        .post("/wsapi/mailbox_reset")
        .add_cookie(cookie::Cookie::new("browserid_session", session.clone()))
        .json(&json!({ "csrf": csrf, "email": "dan@gmail.com", "pass": "a-new-password" }))
        .await;
    assert_eq!(r.status_code(), 200, "{}", r.text());
    assert_eq!(r.json::<Value>()["recovery"]["needed"], 2, "{}", r.text());
    assert!(ctx.email_sender.sent.read().unwrap().is_empty(), "no code is mailed");
}

/// With one address the one proof meets the account's rule, so the Google
/// sign-in signs in to the account and the record becomes Google-proven,
/// whether or not the account has a password (as a mailed code would).
#[tokio::test]
async fn cold_claim_meeting_the_account_rule_signs_in() {
    let (ctx, mock) = oidc_context().await;
    let owner = mail_proven_account(&ctx, "dan@gmail.com", "password123");

    let (st, nonce, flow) = begin_claim(&ctx, "dan@gmail.com").await;
    mock.respond_with(base_claims("dan@gmail.com", &nonce, "google-sub-1"));
    let resp = ctx
        .server
        .get(&format!("/oidc/callback?code=c&state={st}"))
        .add_cookie(flow)
        .await;
    assert!(location_of(&resp).contains("status=ok"), "{}", location_of(&resp));
    resp.maybe_cookie("browserid_session").expect("signs in");
    let rec = ctx.user_store.get_email("dan@gmail.com").unwrap().unwrap();
    assert_eq!(rec.user_id, owner, "same account");
    assert_eq!(rec.proof, ProofMethod::Oidc);
}

/// Once Google sign-in covers gmail, a code is no longer mailed to a gmail
/// address; a Workspace domain, a guess from its mail servers, keeps both.
#[tokio::test]
async fn a_code_is_not_mailed_to_a_gmail_address() {
    let (ctx, _mock) = oidc_context().await;
    for (email, status) in [("new@gmail.com", 403), ("new@acme.test", 200)] {
        let r = ctx.server.post("/wsapi/stage_mailbox_code").json(&json!({ "email": email })).await;
        assert_eq!(r.status_code(), status, "{email}: {}", r.text());
    }
    assert!(ctx.email_sender.get_code("new@gmail.com").is_none());
    assert!(ctx.email_sender.get_code("new@acme.test").is_some());
}

/// A cert issued for a gmail address on a mailed code, before Google
/// sign-in covered gmail, is revoked the first time anyone asks about a
/// gmail address; one already issued under Google is kept.
#[tokio::test]
async fn certs_issued_on_a_mailed_code_are_revoked_once_google_covers_the_domain() {
    use browserid_broker::store::DeviceCertRecord;
    let (ctx, _mock) = oidc_context().await;
    let owner = mail_proven_account(&ctx, "old@gmail.com", "password123");
    let row = |prov: &str, key: &str, email: &str| DeviceCertRecord {
        id: 0,
        user_id: owner,
        identities: vec![email.to_string()],
        purpose: "authentication".into(),
        holder: "h.1".into(),
        pubkey: key.into(),
        iss: "localhost:3000".into(),
        issued_at: chrono::Utc::now(),
        expires_at: chrono::Utc::now() + chrono::Duration::days(90),
        revoked_at: None,
        status_uri: None,
        status_idx: None,
        prov: prov.into(),
        login_key_id: None,
    };
    ctx.user_store.insert_device_cert(row("smtp", "k-mail", "old@gmail.com")).unwrap();
    ctx.user_store.insert_device_cert(row("smtp", "k-agent", "old+bot@gmail.com")).unwrap();
    ctx.user_store.insert_device_cert(row("oidc", "k-google", "old@gmail.com")).unwrap();
    ctx.user_store.insert_device_cert(row("smtp", "k-workspace", "old@acme.test")).unwrap();

    let r = ctx.server.get("/wsapi/address_info?email=someone.else@gmail.com").await;
    assert_eq!(r.status_code(), 200);
    ctx.server.get("/wsapi/address_info?email=someone@acme.test").await;

    let revoked = |key: &str| ctx.user_store.get_device_cert_by_pubkey(key).unwrap().unwrap().revoked_at.is_some();
    assert!(revoked("k-mail"));
    assert!(revoked("k-agent"), "agent identities go with the domain");
    assert!(!revoked("k-google"));
    assert!(!revoked("k-workspace"), "a Workspace domain keeps both proofs");
}

/// At a Workspace domain, where a mailed code and a Google sign-in are both
/// good (a gmail address never gets the mail-class cert this starts from).
/// The upgrade ceremony (owner's case): password session + Google proof →
/// the record links (Smtp → Oidc, E3 → E2) and the very same claim's bridge
/// grant mints certs with the BRIDGE's ~1wk TTL.
#[tokio::test]
async fn password_confirmed_claim_upgrades_the_record_to_e2_and_mints() {
    let (ctx, mock) = oidc_context().await;
    let session =
        create_user(&ctx.server, &ctx.email_sender, "dan@acme.test", "password123").await;
    let owner = ctx.user_store.get_email("dan@acme.test").unwrap().unwrap().user_id;

    // A pre-upgrade (E3-class, 90d) device cert issued under the full session.
    // The class upgrade below must kill it — cached certs never outlive the
    // provenance rules they were issued under (kts0).
    let old_device_kp = browserid_core::KeyPair::generate();
    let csrf0 = common::get_csrf(&ctx.server, &session).await;
    let resp = ctx
        .server
        .post("/device/issue")
        .add_cookie(cookie::Cookie::new("browserid_session", session.clone()))
        .json(&json!({
            "csrf": csrf0, "email": "dan@acme.test",
            "device_pubkey": old_device_kp.public_key().to_typed(),
            "config_pubkey": browserid_core::KeyPair::generate().public_key().to_typed(),
        }))
        .await;
    assert_eq!(resp.status_code(), 200, "{}", resp.text());
    let old_cert = resp.json::<Value>()["device_cert"].as_str().unwrap().to_string();
    let old_holder = browserid_core::device::DeviceCert::parse(&old_cert)
        .unwrap()
        .holder()
        .clone();

    // The claim runs under the account's session (the dialog's step-up path).
    let (st, nonce, flow) = begin_claim(&ctx, "dan@acme.test").await;
    let mut claims = base_claims("dan@acme.test", &nonce, "google-sub-1");
    claims["hd"] = json!("acme.test");
    mock.respond_with(claims);
    let resp = ctx
        .server
        .get(&format!("/oidc/callback?code=c&state={st}"))
        .add_cookie(flow)
        .add_cookie(cookie::Cookie::new("browserid_session", session.clone()))
        .await;
    assert!(location_of(&resp).contains("status=ok"), "{}", location_of(&resp));

    // Linked: same account, now Oidc-proven with the Google subject.
    let rec = ctx.user_store.get_email("dan@acme.test").unwrap().unwrap();
    assert_eq!(rec.user_id, owner);
    assert_eq!(rec.proof, ProofMethod::Oidc);
    assert!(rec.proof_subject.is_some());

    // The pre-upgrade cert died with the class change: minting with it is
    // refused 'revoked'.
    let areq = browserid_core::device::AccessRequest::create(
        "localhost:3000",
        "dan@acme.test",
        old_holder,
        &browserid_core::KeyPair::generate().public_key(),
        "jti-upgrade-1",
        &old_device_kp,
    )
    .unwrap();
    let resp = ctx
        .server
        .post("/access/mint")
        .json(&json!({ "device_cert": old_cert, "access_request": areq.encoded() }))
        .await;
    assert_eq!(resp.status_code(), 403, "{}", resp.text());
    assert!(resp.text().contains("revoked"), "{}", resp.text());

    // The claim's bridge grant mints — and the TTL is the bridge's (~7d),
    // not the broker's 90d (pr3a, end-to-end through the upgrade).
    let csrf = common::get_csrf(&ctx.server, &session).await;
    let resp = ctx
        .server
        .post("/device/issue")
        .add_cookie(cookie::Cookie::new("browserid_session", session))
        .json(&json!({
            "csrf": csrf, "email": "dan@acme.test",
            "device_pubkey": browserid_core::KeyPair::generate().public_key().to_typed(),
            "config_pubkey": browserid_core::KeyPair::generate().public_key().to_typed(),
        }))
        .await;
    assert_eq!(resp.status_code(), 200, "{}", resp.text());
    let body: Value = resp.json();
    let cert =
        browserid_core::device::DeviceCert::parse(body["device_cert"].as_str().unwrap()).unwrap();
    assert_eq!(cert.claims().exp - cert.claims().iat, 7 * 24 * 3600);
}

/// A PASSWORDLESS SMTP-proven record is mailbox continuity, not a change of
/// hands: the cold Google proof signs into the owning account and upgrades
/// the proof, instead of orphaning the account by transferring the address.
#[tokio::test]
async fn cold_claim_of_a_passwordless_smtp_record_signs_into_the_owning_account() {
    let (ctx, mock) = oidc_context().await;
    let user_id = ctx.user_store.create_user_no_password().unwrap();
    ctx.user_store.add_email(user_id, "dan@gmail.com", true).unwrap();

    let (st, nonce, flow) = begin_claim(&ctx, "dan@gmail.com").await;
    mock.respond_with(base_claims("dan@gmail.com", &nonce, "google-sub-1"));
    let resp = ctx
        .server
        .get(&format!("/oidc/callback?code=c&state={st}"))
        .add_cookie(flow)
        .await;
    assert!(location_of(&resp).contains("status=ok"), "{}", location_of(&resp));
    resp.maybe_cookie("browserid_session").expect("signs in");

    let rec = ctx.user_store.get_email("dan@gmail.com").unwrap().unwrap();
    assert_eq!(rec.user_id, user_id, "same account — no transfer");
    assert_eq!(rec.proof, ProofMethod::Oidc, "proof upgraded");
}

/// A password-backed Oidc record under a DIFFERENT Google subject is also
/// refused (not transferred): a recycled-mailbox holder's channel into a
/// password-backed account is the reset flow, never a cold re-bind.
#[tokio::test]
async fn cold_reclaim_with_new_subject_is_refused_for_password_backed_accounts() {
    let (ctx, mock) = oidc_context().await;
    let owner = mail_proven_account(&ctx, "dan@gmail.com", "password123");
    ctx.user_store
        .set_email_proof(
            "dan@gmail.com",
            ProofMethod::Oidc,
            Some(&format!("{GOOGLE_ISSUER}#google-sub-1")),
        )
        .unwrap();

    let (st, nonce, flow) = begin_claim(&ctx, "dan@gmail.com").await;
    mock.respond_with(base_claims("dan@gmail.com", &nonce, "google-sub-OTHER"));
    let resp = ctx
        .server
        .get(&format!("/oidc/callback?code=c&state={st}"))
        .add_cookie(flow)
        .await;
    let loc = location_of(&resp);
    assert!(loc.contains("oidc_error=") && loc.contains("password"), "{loc}");

    let rec = ctx.user_store.get_email("dan@gmail.com").unwrap().unwrap();
    assert_eq!(rec.user_id, owner, "must not transfer out of a password-backed account");
    assert_eq!(
        rec.proof_subject.as_deref(),
        Some(format!("{GOOGLE_ISSUER}#google-sub-1").as_str()),
        "subject unchanged"
    );
}

// --- lrhe: broker-enforced ceremony visibility -------------------------------

/// First link → full consent; linked + freshly stamped → silent; linked but
/// never stamped (legacy rows) → visible confirm. Google auto-approves these
/// scopes without a prompt param, so this policy is the ONLY visibility.
#[tokio::test]
async fn claim_prompt_follows_the_visibility_policy() {
    let (ctx, mock) = oidc_context().await;

    // Unknown address: first connection → the full authorize framing.
    let resp = ctx.server.get("/oidc/claim?email=fresh@gmail.com").await;
    assert!(location_of(&resp).contains("prompt=consent"), "{}", location_of(&resp));

    // Existing SMTP-proven record (class change pending) → also consent.
    let uid = ctx.user_store.create_user_no_password().unwrap();
    ctx.user_store.add_email(uid, "linkme@gmail.com", true).unwrap();
    let resp = ctx.server.get("/oidc/claim?email=linkme@gmail.com").await;
    assert!(location_of(&resp).contains("prompt=consent"), "{}", location_of(&resp));

    // Completing a VISIBLE claim stamps the interactive proof.
    let (st, nonce, flow) = begin_claim(&ctx, "linkme@gmail.com").await;
    mock.respond_with(base_claims("linkme@gmail.com", &nonce, "sub-1"));
    let resp = ctx
        .server
        .get(&format!("/oidc/callback?code=c&state={st}"))
        .add_cookie(flow)
        .await;
    assert!(location_of(&resp).contains("status=ok"), "{}", location_of(&resp));
    assert!(
        ctx.user_store
            .email_interactive_proof_at("linkme@gmail.com")
            .unwrap()
            .is_some(),
        "visible ceremony must stamp the interactive proof"
    );

    // Linked + fresh stamp → routine renewal, fully silent (no prompt).
    let resp = ctx.server.get("/oidc/claim?email=linkme@gmail.com").await;
    assert!(!location_of(&resp).contains("prompt="), "{}", location_of(&resp));

    // Linked but never stamped (every pre-lrhe row) → one visible confirm.
    let uid2 = ctx.user_store.create_user_no_password().unwrap();
    ctx.user_store.add_email(uid2, "legacy@gmail.com", true).unwrap();
    ctx.user_store
        .set_email_proof("legacy@gmail.com", ProofMethod::Oidc, Some("sub-legacy"))
        .unwrap();
    let resp = ctx.server.get("/oidc/claim?email=legacy@gmail.com").await;
    assert!(
        location_of(&resp).contains("prompt=select_account"),
        "{}",
        location_of(&resp)
    );
}

/// The interactive-proof stamp round-trips on the real SQLite store
/// (migration v31 column).
#[test]
fn sqlite_interactive_proof_round_trip() {
    let dir = tempfile::TempDir::new().unwrap();
    let store = browserid_broker::store::SqliteStore::open(
        dir.path().join("t.db").to_str().unwrap(),
    )
    .unwrap();
    let uid = store.create_user("hash").unwrap();
    store.add_email(uid, "x@gmail.com", true).unwrap();
    assert!(store.email_interactive_proof_at("x@gmail.com").unwrap().is_none());
    store.set_email_interactive_proof_now("x@gmail.com").unwrap();
    assert!(store.email_interactive_proof_at("x@gmail.com").unwrap().is_some());
}

/// A Workspace address proved by Google can be proved again by a mailed
/// code (the domain may have stopped allowing Google sign-in): the lookup
/// says a code is also good, the record follows the newer proof, and what
/// was issued under the Google proof stops working.
#[tokio::test]
async fn a_workspace_address_proved_by_google_is_reproved_by_a_mailed_code() {
    let (ctx, _mock) = oidc_context().await;
    let info = |email: &'static str| {
        let server = &ctx.server;
        async move { server.get(&format!("/wsapi/address_info?email={email}")).await.json::<Value>() }
    };
    let acme = info("dan@acme.test").await;
    assert_eq!(acme["proof"], "oidc", "{acme}");
    assert_eq!(acme["mailed_code"], true, "{acme}");
    let gmail = info("dan@gmail.com").await;
    assert!(gmail.get("mailed_code").is_none(), "{gmail}");

    let uid = ctx.user_store.create_user_no_password().unwrap();
    ctx.user_store.add_email(uid, "dan@acme.test", true).unwrap();
    ctx.user_store
        .set_email_proof("dan@acme.test", ProofMethod::Oidc, Some(&format!("{GOOGLE_ISSUER}#ws-1")))
        .unwrap();
    ctx.user_store
        .insert_device_cert(browserid_broker::store::DeviceCertRecord {
            id: 0,
            user_id: uid,
            identities: vec!["dan@acme.test".into()],
            purpose: "authentication".into(),
            holder: "h.1".into(),
            pubkey: "k-google".into(),
            iss: "localhost:3000".into(),
            issued_at: chrono::Utc::now(),
            expires_at: chrono::Utc::now() + chrono::Duration::days(7),
            revoked_at: None,
            status_uri: None,
            status_idx: None,
            prov: "oidc".into(),
            login_key_id: None,
        })
        .unwrap();

    let r = ctx.server.post("/wsapi/stage_mailbox_code").json(&json!({ "email": "dan@acme.test" })).await;
    assert_eq!(r.status_code(), 200, "{}", r.text());
    let code = ctx.email_sender.get_code("dan@acme.test").unwrap();
    let r = ctx
        .server
        .post("/wsapi/complete_mailbox_code")
        .json(&json!({ "email": "dan@acme.test", "token": code }))
        .await;
    assert_eq!(r.status_code(), 200, "{}", r.text());
    assert_eq!(r.json::<Value>()["enrolled"], true, "{}", r.text());

    let rec = ctx.user_store.get_email("dan@acme.test").unwrap().unwrap();
    assert_eq!(rec.user_id, uid);
    assert_eq!(rec.proof, ProofMethod::Smtp);
    assert!(ctx.user_store.get_device_cert_by_pubkey("k-google").unwrap().unwrap().revoked_at.is_some());

    // The session the code opened issues for the address, on the mailed proof.
    let session = r.cookie("browserid_session").value().to_string();
    let csrf = common::get_csrf(&ctx.server, &session).await;
    let r = ctx
        .server
        .post("/device/issue")
        .add_cookie(cookie::Cookie::new("browserid_session", session))
        .json(&json!({
            "csrf": csrf, "email": "dan@acme.test",
            "device_pubkey": browserid_core::KeyPair::generate().public_key().to_typed(),
            "config_pubkey": browserid_core::KeyPair::generate().public_key().to_typed(),
        }))
        .await;
    assert_eq!(r.status_code(), 200, "{}", r.text());
}

/// One gmail mailbox answers to many spellings. A Google sign-in is for the
/// address as asked: a `+tag` address is its own identity, proved by the
/// same Google account as the plain one, and an address an account already
/// holds keeps its spelling. Only a new address has its dots dropped.
#[tokio::test]
async fn a_google_sign_in_is_for_the_address_as_asked() {
    let (ctx, mock) = oidc_context().await;
    // Held already, as accounts made by mailed code are: a +tag address in
    // its own account, and a dotted one.
    let tagged = ctx.user_store.create_user_no_password().unwrap();
    ctx.user_store.add_email(tagged, "dan+1@gmail.com", true).unwrap();
    let dotted = ctx.user_store.create_user_no_password().unwrap();
    ctx.user_store.add_email(dotted, "d.an@gmail.com", true).unwrap();

    // (asked, identity proved, account it lands in if it existed)
    for (asked, identity, account) in [
        ("dan+1@gmail.com", "dan+1@gmail.com", Some(tagged)),
        ("d.an@gmail.com", "d.an@gmail.com", Some(dotted)),
        ("Dan@gmail.com", "dan@gmail.com", None),
        ("da.n+shop@gmail.com", "dan+shop@gmail.com", None),
    ] {
        let (st, nonce, flow) = begin_claim(&ctx, &asked.replace('+', "%2B")).await;
        // Google names the mailbox, whatever spelling was asked for.
        mock.respond_with(base_claims("dan@gmail.com", &nonce, "google-sub-1"));
        let resp = ctx.server.get(&format!("/oidc/callback?code=c&state={st}")).add_cookie(flow).await;
        let loc = location_of(&resp);
        assert!(loc.contains("status=ok"), "{asked}: {loc}");
        let rec = ctx.user_store.get_email(identity).unwrap().unwrap_or_else(|| panic!("{asked}: no record for {identity}"));
        assert_eq!(rec.proof, ProofMethod::Oidc, "{asked}");
        if let Some(account) = account {
            assert_eq!(rec.user_id, account, "{asked}: stays in its account");
        }
    }
    assert_ne!(
        ctx.user_store.get_email("dan+1@gmail.com").unwrap().unwrap().user_id,
        ctx.user_store.get_email("dan@gmail.com").unwrap().unwrap().user_id,
        "the +tag address and the plain one stay separate identities"
    );

    // Another Google account proves none of them.
    let (st, nonce, flow) = begin_claim(&ctx, "dan%2B1@gmail.com").await;
    mock.respond_with(base_claims("eve@gmail.com", &nonce, "google-sub-eve"));
    let resp = ctx.server.get(&format!("/oidc/callback?code=c&state={st}")).add_cookie(flow).await;
    assert!(location_of(&resp).contains("oidc_error="), "{}", location_of(&resp));

    // An agent identity is not signed in to itself.
    ctx.user_store
        .add_email_with_type(tagged, "dan+1+bot@gmail.com", true, browserid_broker::store::EmailType::Agent)
        .unwrap();
    let resp = ctx.server.get("/oidc/claim?email=dan%2B1%2Bbot@gmail.com").await;
    assert_eq!(resp.status_code(), 400);
}
