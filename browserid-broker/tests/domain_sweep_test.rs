//! A domain whose addresses come to be proved another way (fallback-idp-api-v1
//! §3.2): the certs this broker issued under the earlier answer are revoked
//! as soon as anyone asks about an address there, and nothing new is issued
//! except under the current answer.

mod common;

use browserid_broker::state::MockPrimaryIdp;
use browserid_broker::store::UserStore;
use common::*;
use serde_json::{json, Value};

async fn issue(ctx: &TestContext, session: &str, email: &str, kp: &browserid_core::KeyPair) -> axum_test::TestResponse {
    let csrf = common::get_csrf(&ctx.server, session).await;
    ctx.server
        .post("/device/issue")
        .add_cookie(cookie::Cookie::new("browserid_session", session.to_string()))
        .json(&json!({
            "csrf": csrf, "email": email,
            "device_pubkey": kp.public_key().to_typed(),
            "config_pubkey": browserid_core::KeyPair::generate().public_key().to_typed(),
        }))
        .await
}

async fn mint(ctx: &TestContext, cert: &str, email: &str, kp: &browserid_core::KeyPair, jti: &str) -> axum_test::TestResponse {
    let holder = browserid_core::device::DeviceCert::parse(cert).unwrap().holder().clone();
    let areq = browserid_core::device::AccessRequest::create(
        "localhost:3000", email, holder, &browserid_core::KeyPair::generate().public_key(), jti, kp,
    )
    .unwrap();
    ctx.server
        .post("/access/mint")
        .json(&json!({ "device_cert": cert, "access_request": areq.encoded() }))
        .await
}

async fn own_issuer_comes_online(ctx: &TestContext, domain: &str) {
    ctx.state
        .register_mock_primary_idp(
            domain.to_string(),
            MockPrimaryIdp {
                auth_path: "/browserid/auth".into(),
                prov_path: "/browserid/provision".into(),
                base_url: "http://localhost:4000".into(),
            },
        )
        .await;
}

/// t0 a mailed code proves one@corp.example; t1 corp.example brings its own
/// issuer online; t2 someone else types an address there; t3 the first
/// person's cert is already dead, with no action of theirs; t4 their browser
/// is refused a new one and goes back to the address's sign-in.
#[tokio::test]
async fn an_own_issuer_coming_online_revokes_what_the_broker_issued() {
    let ctx = create_test_context();
    let session = create_user(&ctx.server, &ctx.email_sender, "one@corp.example", "password123").await;
    let user = ctx.user_store.get_email("one@corp.example").unwrap().unwrap().user_id;
    let kp = browserid_core::KeyPair::generate();
    let resp = issue(&ctx, &session, "one@corp.example", &kp).await;
    assert_eq!(resp.status_code(), 200, "{}", resp.text());
    let cert = resp.json::<Value>()["device_cert"].as_str().unwrap().to_string();
    assert_eq!(mint(&ctx, &cert, "one@corp.example", &kp, "jti-a").await.status_code(), 200);
    // An address elsewhere on the same account is left alone.
    let other = create_user(&ctx.server, &ctx.email_sender, "one@elsewhere.example", "password123").await;
    let okp = browserid_core::KeyPair::generate();
    let ocert = issue(&ctx, &other, "one@elsewhere.example", &okp).await.json::<Value>()["device_cert"]
        .as_str().unwrap().to_string();

    own_issuer_comes_online(&ctx, "corp.example").await;
    let live = |ctx: &TestContext| {
        ctx.user_store.list_device_certs(user).unwrap().iter().filter(|c| c.revoked_at.is_none()).count()
    };
    assert!(live(&ctx) > 0, "nothing is revoked until someone asks");

    let resp = ctx.server.get("/wsapi/address_info?email=two@corp.example").await;
    assert_eq!(resp.status_code(), 200);
    assert_eq!(live(&ctx), 0, "every cert the broker issued for the domain is revoked");

    let resp = mint(&ctx, &cert, "one@corp.example", &kp, "jti-b").await;
    assert_eq!(resp.status_code(), 403, "{}", resp.text());
    assert!(resp.text().contains("revoked"), "{}", resp.text());
    let resp = issue(&ctx, &session, "one@corp.example", &browserid_core::KeyPair::generate()).await;
    assert_eq!(resp.status_code(), 403, "{}", resp.text());
    assert!(resp.text().contains("its own IdP"), "{}", resp.text());

    assert_eq!(mint(&ctx, &ocert, "one@elsewhere.example", &okp, "jti-c").await.status_code(), 200);
}

/// A cert the registry has no row for is still refused at the mint, and its
/// own status bit is flipped.
#[tokio::test]
async fn the_mint_refuses_a_cert_issued_under_an_earlier_answer_on_first_sight() {
    let ctx = create_test_context();
    let session = create_user(&ctx.server, &ctx.email_sender, "one@corp.example", "password123").await;
    let kp = browserid_core::KeyPair::generate();
    let cert = issue(&ctx, &session, "one@corp.example", &kp).await.json::<Value>()["device_cert"]
        .as_str().unwrap().to_string();
    own_issuer_comes_online(&ctx, "corp.example").await;
    // No lookup in between: the mint itself is the first to ask.
    let resp = mint(&ctx, &cert, "one@corp.example", &kp, "jti-d").await;
    assert_eq!(resp.status_code(), 403, "{}", resp.text());
    let user = ctx.user_store.get_email("one@corp.example").unwrap().unwrap().user_id;
    assert!(ctx.user_store.list_device_certs(user).unwrap().iter().all(|c| c.revoked_at.is_some()));
}

/// The registry records a cert the browser attaches under the class the
/// address is proved by now, as issuing does: a row that said "mail" for a
/// Google-proved address would be revoked by the next sweep.
#[test]
fn an_attached_cert_is_recorded_under_the_address_s_current_proof() {
    use browserid_broker::registrar_glue::BrokerRegistrarStore;
    use browserid_broker::store::{EmailType, ProofMethod};
    use browserid_registrar::models::DeviceCertRecord;
    use browserid_registrar::RegistrarStore;
    let ctx = create_test_context();
    let uid = ctx.user_store.create_user_no_password().unwrap();
    ctx.user_store.add_email(uid, "dan@gmail.com", true).unwrap();
    ctx.user_store.set_email_proof("dan@gmail.com", ProofMethod::Oidc, Some("g#1")).unwrap();
    ctx.user_store.add_email(uid, "dan@plain.example", true).unwrap();
    ctx.user_store.add_email_with_type(uid, "dan+bot@gmail.com", true, EmailType::Agent).unwrap();

    let reg = BrokerRegistrarStore { user_store: ctx.user_store.clone(), session_store: ctx.session_store.clone() };
    for (key, identity, class) in [
        ("k-a", "dan@gmail.com", "oidc"),
        ("k-b", "dan@plain.example", "smtp"),
        ("k-c", "dan+bot@gmail.com", "oidc"),
    ] {
        reg.insert_device_cert(DeviceCertRecord {
            id: 0,
            user_id: uid.0,
            identities: vec![identity.to_string()],
            purpose: "authentication".into(),
            holder: "h.1".into(),
            pubkey: key.into(),
            iss: "localhost:3000".into(),
            issued_at: chrono::Utc::now(),
            expires_at: chrono::Utc::now() + chrono::Duration::days(7),
            revoked_at: None,
            status_uri: None,
            status_idx: None,
            login_key_id: None,
        })
        .unwrap();
        let row = ctx.user_store.get_device_cert_by_pubkey(key).unwrap().unwrap();
        assert_eq!(row.prov, class, "{identity}");
    }
}
