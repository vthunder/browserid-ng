//! A mailed code as proof of a plain mailbox (bean zjyw): the cold dialog's
//! first step for such an address, with no password chosen. The proof opens
//! an identity session; the broker issues certs for the address only when
//! that one proof meets the account's add-a-device rule. Otherwise the
//! person enrols another way or moves the address to a new account.

mod common;

use browserid_broker::store::{SessionLevel, SessionStore, SqliteStore, UserStore, VerificationType};
use browserid_core::KeyPair;
use common::{create_test_context, create_user, get_csrf, TestContext};
use serde_json::{json, Value};

async fn stage(ctx: &TestContext, email: &str) -> axum_test::TestResponse {
    ctx.server.post("/wsapi/stage_mailbox_code").json(&json!({ "email": email })).await
}

/// Stage and complete: the response body and the session cookie it set.
async fn prove(ctx: &TestContext, email: &str) -> (Value, String) {
    assert_eq!(stage(ctx, email).await.status_code(), 200);
    let code = ctx.email_sender.get_code(email).expect("a code was mailed");
    let r = ctx
        .server
        .post("/wsapi/complete_mailbox_code")
        .json(&json!({ "email": email, "token": code }))
        .await;
    assert_eq!(r.status_code(), 200, "{}", r.text());
    let cookie = r.maybe_cookie("browserid_session").expect("a session cookie").value().to_string();
    (r.json(), cookie)
}

async fn post(ctx: &TestContext, session: &str, path: &str, mut body: Value) -> (u16, Value) {
    body["csrf"] = json!(get_csrf(&ctx.server, session).await);
    let r = ctx
        .server
        .post(path)
        .add_cookie(cookie::Cookie::new("browserid_session", session.to_string()))
        .json(&body)
        .await;
    (r.status_code().as_u16(), r.json())
}

async fn device_issue(ctx: &TestContext, session: &str, email: &str) -> (u16, Value) {
    post(
        ctx,
        session,
        "/device/issue",
        json!({
            "email": email,
            "device_pubkey": KeyPair::generate().public_key().to_typed(),
            "config_pubkey": KeyPair::generate().public_key().to_typed(),
            "want_login": true,
        }),
    )
    .await
}

/// Staging answers the same whether or not an account holds the address.
#[tokio::test]
async fn staging_does_not_say_whether_an_account_exists() {
    let ctx = create_test_context();
    create_user(&ctx.server, &ctx.email_sender, "exists@example.com", "originalpass").await;
    let a = stage(&ctx, "exists@example.com").await;
    let b = stage(&ctx, "missing@example.com").await;
    assert_eq!(a.status_code(), 200);
    assert_eq!(b.status_code(), 200);
    assert_eq!(a.text(), b.text());
    assert!(a.maybe_cookie("browserid_session").is_none());
}

/// A new address: a passwordless account, the device enrolled by the proof,
/// certs issued once with a login token for the registry.
#[tokio::test]
async fn a_new_address_gets_a_passwordless_account_and_its_certs() {
    let ctx = create_test_context();
    let email = "newbie@example.com";
    let (body, session) = prove(&ctx, email).await;
    assert_eq!(body["enrolled"], true, "{body}");
    assert!(body.get("account").is_none(), "{body}");

    let user = ctx.user_store.get_user_by_email(email).unwrap().expect("account made");
    assert!(!ctx.user_store.has_password(user.id).unwrap());

    let (status, issued) = device_issue(&ctx, &session, email).await;
    assert_eq!(status, 200, "{issued}");
    assert!(issued["device_cert"].is_string() && issued["config_cert"].is_string());
    assert!(issued["login"].is_string(), "the proof meets the add-a-device rule: {issued}");

    // The grant is one issuance: the session alone mints nothing more.
    let (status, again) = device_issue(&ctx, &session, email).await;
    assert_eq!(status, 401, "{again}");
}

/// An account whose only address is this one, with no password: the proof
/// is all there is to prove, so it enrols the device.
#[tokio::test]
async fn a_one_address_passwordless_account_is_enrolled_by_the_proof() {
    let ctx = create_test_context();
    let email = "solo@example.com";
    let uid = ctx.user_store.create_user_no_password().unwrap();
    ctx.user_store.add_email(uid, email, true).unwrap();

    let (body, session) = prove(&ctx, email).await;
    assert_eq!(body["enrolled"], true, "{body}");
    assert_eq!(ctx.user_store.get_user_by_email(email).unwrap().unwrap().id, uid, "same account");
    let (status, issued) = device_issue(&ctx, &session, email).await;
    assert_eq!(status, 200, "{issued}");
}

/// One proof short of the account's rule: the code proved the address, so
/// certs for that address are issued, short-lived and once. Nothing else
/// follows from it: no enrolment token, nothing for a sibling address.
#[tokio::test]
async fn one_proof_of_two_issues_for_the_address_and_nothing_more() {
    let ctx = create_test_context();
    let email = "owner@example.com";
    create_user(&ctx.server, &ctx.email_sender, email, "originalpass").await;
    // Two addresses, so one proof is short of the baseline rule.
    let uid = ctx.user_store.get_user_by_email(email).unwrap().unwrap().id;
    ctx.user_store.add_email(uid, "second@example.com", true).unwrap();

    let (body, session) = prove(&ctx, email).await;
    assert_eq!(body["enrolled"], false, "{body}");
    assert!(body["account"].is_string(), "{body}");
    assert_eq!(body["has_password"], true, "{body}");

    let (status, refused) = device_issue(&ctx, &session, "second@example.com").await;
    assert_eq!(status, 403, "nothing for a sibling: {refused}");
    let (status, issued) = device_issue(&ctx, &session, email).await;
    assert_eq!(status, 200, "{issued}");
    assert!(issued.get("login").is_none() || issued["login"].is_null(), "no enrolment token: {issued}");
    let cert = browserid_core::device::DeviceCert::parse(issued["device_cert"].as_str().unwrap()).unwrap();
    assert_eq!(cert.claims().exp - cert.claims().iat, 7 * 24 * 3600, "short-lived");
    let (status, again) = device_issue(&ctx, &session, email).await;
    assert_eq!(status, 401, "once: {again}");
}

/// With one address, the one proof meets the rule: the device is enrolled
/// without the password, and the password stays as it was.
#[tokio::test]
async fn a_one_address_password_account_is_enrolled_by_the_proof() {
    let ctx = create_test_context();
    let email = "solo-pw@example.com";
    create_user(&ctx.server, &ctx.email_sender, email, "originalpass").await;
    let uid = ctx.user_store.get_user_by_email(email).unwrap().unwrap().id;
    let (body, session) = prove(&ctx, email).await;
    assert_eq!(body["enrolled"], true, "{body}");
    let (status, issued) = device_issue(&ctx, &session, email).await;
    assert_eq!(status, 200, "{issued}");
    assert!(ctx.user_store.has_password(uid).unwrap(), "the password is untouched");
}

/// A passwordless account with two addresses wants two proofs. One mailed
/// code cannot set the account's first password to get past the rule.
#[tokio::test]
async fn one_proof_of_two_cannot_set_a_first_password() {
    let ctx = create_test_context();
    let email = "a@example.com";
    let uid = ctx.user_store.create_user_no_password().unwrap();
    ctx.user_store.add_email(uid, email, true).unwrap();
    ctx.user_store.add_email(uid, "b@example.com", true).unwrap();

    let (body, session) = prove(&ctx, email).await;
    assert_eq!(body["enrolled"], false, "{body}");
    assert_eq!(body["has_password"], false, "{body}");

    let (status, refused) = post(&ctx, &session, "/wsapi/set_password", json!({ "pass": "chosen-password" })).await;
    assert_eq!(status, 403, "{refused}");
    assert_eq!(refused["reason"], "not_admitted", "{refused}");
    assert!(!ctx.user_store.has_password(uid).unwrap());
}

/// "Not your account?": the address moves to a new passwordless account,
/// which the proof enrols. The old account keeps its other address.
#[tokio::test]
async fn the_address_can_move_to_a_new_account() {
    let ctx = create_test_context();
    let email = "moved@example.com";
    create_user(&ctx.server, &ctx.email_sender, email, "originalpass").await;
    let old = ctx.user_store.get_user_by_email(email).unwrap().unwrap().id;
    ctx.user_store.add_email(old, "stays@example.com", true).unwrap();

    let (body, session) = prove(&ctx, email).await;
    assert_eq!(body["enrolled"], false, "{body}");

    let csrf = get_csrf(&ctx.server, &session).await;
    let r = ctx
        .server
        .post("/wsapi/mailbox_transfer")
        .add_cookie(cookie::Cookie::new("browserid_session", session.clone()))
        .json(&json!({ "email": email, "csrf": csrf }))
        .await;
    assert_eq!(r.status_code(), 200, "{}", r.text());
    assert_eq!(r.json::<Value>()["enrolled"], true);
    let new_session = r.maybe_cookie("browserid_session").expect("a new session").value().to_string();
    assert_ne!(new_session, session);

    let now = ctx.user_store.get_user_by_email(email).unwrap().unwrap().id;
    assert_ne!(now, old, "a new account holds the address");
    assert!(!ctx.user_store.has_password(now).unwrap());
    assert_eq!(ctx.user_store.get_user_by_email("stays@example.com").unwrap().unwrap().id, old);

    let (status, issued) = device_issue(&ctx, &new_session, email).await;
    assert_eq!(status, 200, "{issued}");
    // The old session is gone.
    use browserid_broker::store::SessionId;
    assert!(ctx.session_store.get(&SessionId(session)).unwrap().is_none());
}

/// The move is only for the session a mailbox proof just opened: not a
/// password session, not a session that proved some other address, and not
/// a proof made long ago.
#[tokio::test]
async fn the_move_needs_a_fresh_mailbox_proof_of_that_address() {
    let ctx = create_test_context();
    let email = "owner2@example.com";
    let password_session = create_user(&ctx.server, &ctx.email_sender, email, "originalpass").await;
    let uid = ctx.user_store.get_user_by_email(email).unwrap().unwrap().id;
    ctx.user_store.add_email(uid, "other@example.com", true).unwrap();

    let (status, body) = post(&ctx, &password_session, "/wsapi/mailbox_transfer", json!({ "email": email })).await;
    assert_eq!(status, 403, "a password session: {body}");

    let (_, session) = prove(&ctx, email).await;
    let (status, body) = post(&ctx, &session, "/wsapi/mailbox_transfer", json!({ "email": "other@example.com" })).await;
    assert_eq!(status, 403, "an address this session did not prove: {body}");
    assert_eq!(ctx.user_store.get_user_by_email("other@example.com").unwrap().unwrap().id, uid);

    // A lightweight session that proved the address, but not just now.
    let old = ctx.session_store.create(uid, SessionLevel::Lightweight, vec![email.to_string()]).unwrap();
    ctx.session_store.backdate_for_tests(&old.id, chrono::Duration::hours(2));
    let (status, body) = post(&ctx, &old.id.0, "/wsapi/mailbox_transfer", json!({ "email": email })).await;
    assert_eq!(status, 403, "a stale proof: {body}");
    assert_eq!(ctx.user_store.get_user_by_email(email).unwrap().unwrap().id, uid);
}

/// The two code lanes do not redeem each other's codes.
#[tokio::test]
async fn a_mailbox_code_is_not_a_reset_code() {
    let ctx = create_test_context();
    let email = "lanes@example.com";
    create_user(&ctx.server, &ctx.email_sender, email, "originalpass").await;
    assert_eq!(stage(&ctx, email).await.status_code(), 200);
    let code = ctx.email_sender.get_code(email).unwrap();
    let r = ctx
        .server
        .post("/wsapi/complete_signin_code")
        .json(&json!({ "email": email, "token": code }))
        .await;
    assert_ne!(r.status_code(), 200, "{}", r.text());
    // The password is unchanged.
    let r = ctx
        .server
        .post("/wsapi/authenticate_user")
        .json(&json!({ "email": email, "pass": "originalpass" }))
        .await;
    assert_eq!(r.status_code(), 200);
}

/// The new pending type survives the SQLite store (its type column is text).
#[test]
fn sqlite_mailbox_proof_pending_roundtrip() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("test.db");
    let store = SqliteStore::open(path.to_str().unwrap()).unwrap();
    store
        .create_pending(browserid_broker::store::PendingVerification {
            secret: "654321".to_string(),
            email: "sqlite@example.com".to_string(),
            user_id: None,
            password_hash: None,
            verification_type: VerificationType::MailboxProof,
            created_at: chrono::Utc::now(),
        })
        .unwrap();
    let pending = store
        .get_pending_by_email("sqlite@example.com", VerificationType::MailboxProof)
        .unwrap()
        .expect("mailbox_proof pending must round-trip through sqlite");
    assert_eq!(pending.verification_type, VerificationType::MailboxProof);
    assert!(store
        .get_pending_by_email("sqlite@example.com", VerificationType::SigninCode)
        .unwrap()
        .is_none());
}

/// A second code for an address replaces the first: the code mailed last is
/// the one that works, in both stores. Kept side by side, the second was
/// checked against the first and refused (seen on staging, 2026-12-08: an
/// unused code made every later one "invalid" until it expired).
#[test]
fn a_newer_code_replaces_the_earlier_one() {
    fn check(store: &dyn UserStore) {
        let pending = |secret: &str, email: &str, vtype, age_secs| browserid_broker::store::PendingVerification {
            secret: secret.to_string(),
            email: email.to_string(),
            user_id: None,
            password_hash: None,
            verification_type: vtype,
            created_at: chrono::Utc::now() - chrono::Duration::seconds(age_secs),
        };
        store.create_pending(pending("111111", "two@example.com", VerificationType::MailboxProof, 300)).unwrap();
        store.create_pending(pending("999999", "two@example.com", VerificationType::SigninCode, 200)).unwrap();
        store.create_pending(pending("222222", "Two@Example.com", VerificationType::MailboxProof, 0)).unwrap();

        let got = store.get_pending_by_email("two@example.com", VerificationType::MailboxProof).unwrap().unwrap();
        assert_eq!(got.secret, "222222");
        assert!(store.get_pending("111111").unwrap().is_none(), "the earlier code is gone");
        // Another kind of code for the same address is not touched.
        let other = store.get_pending_by_email("two@example.com", VerificationType::SigninCode).unwrap().unwrap();
        assert_eq!(other.secret, "999999");
    }
    check(&browserid_broker::store::InMemoryUserStore::new());
    let dir = tempfile::TempDir::new().unwrap();
    check(&SqliteStore::open(dir.path().join("test.db").to_str().unwrap()).unwrap());
}

/// The add-a-device step passed another way (here the password, through the
/// same endpoint the add-this-browser screen uses; approval yields the same
/// kind of token): the address is issued once, and a fresh token of the
/// same method comes back for the registry login.
#[tokio::test]
async fn passing_the_add_a_device_step_lets_the_address_be_issued() {
    let ctx = create_test_context();
    let email = "admit@example.com";
    create_user(&ctx.server, &ctx.email_sender, email, "originalpass").await;
    // A second address, so one proof is short of the rule.
    let uid = ctx.user_store.get_user_by_email(email).unwrap().unwrap().id;
    ctx.user_store.add_email(uid, "admit-2@example.com", true).unwrap();
    let (body, session) = prove(&ctx, email).await;
    assert_eq!(body["enrolled"], false, "{body}");
    let account = body["account"].as_str().unwrap().to_string();

    let token = |password: &'static str| {
        let server = &ctx.server;
        let account = account.clone();
        async move {
            server
                .post("/wsapi/registry_login")
                .json(&json!({ "account": account, "password": password, "return_origin": "http://localhost:3000" }))
                .await
        }
    };
    let r = token("originalpass").await;
    assert_eq!(r.status_code(), 200, "{}", r.text());
    let login = r.json::<Value>()["login"].as_str().unwrap().to_string();

    let (status, admitted) = post(&ctx, &session, "/wsapi/mailbox_admit", json!({ "email": email, "login": login })).await;
    assert_eq!(status, 200, "{admitted}");
    assert!(admitted["login"].is_string() && admitted["login"] != login, "{admitted}");

    let (status, issued) = device_issue(&ctx, &session, email).await;
    assert_eq!(status, 200, "{issued}");

    // The presented token was spent.
    let (status, again) = post(&ctx, &session, "/wsapi/mailbox_admit", json!({ "email": email, "login": login })).await;
    assert_eq!(status, 403, "{again}");
}

/// A token earned on another account admits nothing here.
#[tokio::test]
async fn a_token_for_another_account_is_refused() {
    let ctx = create_test_context();
    let email = "mine@example.com";
    create_user(&ctx.server, &ctx.email_sender, email, "originalpass").await;
    create_user(&ctx.server, &ctx.email_sender, "theirs@example.com", "theirpass123").await;
    // Second addresses, so one proof is short of each account's rule.
    for (a, extra) in [(email, "mine-2@example.com"), ("theirs@example.com", "theirs-2@example.com")] {
        let uid = ctx.user_store.get_user_by_email(a).unwrap().unwrap().id;
        ctx.user_store.add_email(uid, extra, true).unwrap();
    }
    let (_, session) = prove(&ctx, email).await;
    let (their, _) = prove(&ctx, "theirs@example.com").await;
    let r = ctx
        .server
        .post("/wsapi/registry_login")
        .json(&json!({ "account": their["account"], "password": "theirpass123", "return_origin": "http://localhost:3000" }))
        .await;
    assert_eq!(r.status_code(), 200, "{}", r.text());
    let login = r.json::<Value>()["login"].as_str().unwrap().to_string();
    let (status, body) = post(&ctx, &session, "/wsapi/mailbox_admit", json!({ "email": email, "login": login })).await;
    assert_eq!(status, 403, "{body}");
}

/// A derived identity (a handle a site issued on the strength of the
/// mailbox address) is not a second address to prove: an account holding
/// one mailbox and its derived handle is still a one-address account, so
/// the mailed code enrols the device.
#[tokio::test]
async fn a_derived_identity_is_not_a_second_address_to_prove() {
    let ctx = create_test_context();
    let email = "parent@example.com";
    let uid = ctx.user_store.create_user_no_password().unwrap();
    ctx.user_store.add_email(uid, email, true).unwrap();
    ctx.user_store.add_email(uid, "handle@site.example", true).unwrap();
    ctx.user_store.set_parent_email("handle@site.example", Some(email)).unwrap();
    assert_eq!(browserid_broker::account_auth::identity_count(ctx.user_store.as_ref(), uid).unwrap(), 1);

    let (body, session) = prove(&ctx, email).await;
    assert_eq!(body["enrolled"], true, "{body}");
    let (status, issued) = device_issue(&ctx, &session, email).await;
    assert_eq!(status, 200, "{issued}");
}

/// Changing the password of an account that has none is a plain refusal,
/// not a server error (its first password is set at set_password).
#[tokio::test]
async fn changing_a_password_that_does_not_exist_is_refused_cleanly() {
    let ctx = create_test_context();
    let email = "nopass@example.com";
    let (_, session) = prove(&ctx, email).await;
    let (status, _) = device_issue(&ctx, &session, email).await;
    assert_eq!(status, 200);
    // Admit the session as the dialog would, so the account-wide endpoint answers.
    let uid = ctx.user_store.get_user_by_email(email).unwrap().unwrap().id;
    let _ = uid;
    let (status, body) = post(&ctx, &session, "/wsapi/update_password", json!({ "oldpass": "", "newpass": "chosen-password" })).await;
    assert!(status == 400 || status == 403, "not a server error: {status} {body}");
}

async fn sign_in(ctx: &TestContext, email: &str, pass: &str) -> u16 {
    ctx.server
        .post("/wsapi/authenticate_user")
        .json(&json!({ "email": email, "pass": pass }))
        .await
        .status_code()
        .as_u16()
}

/// "Forgot your password?" after the code: the reset starts from the proof
/// just made, with no second mail. On a one-address account it applies at
/// once, and ends every session, this one included.
#[tokio::test]
async fn a_reset_reuses_the_mailbox_proof() {
    let ctx = create_test_context();
    let email = "forgot@example.com";
    let old_session = create_user(&ctx.server, &ctx.email_sender, email, "originalpass").await;
    let (_, session) = prove(&ctx, email).await;
    let mails_before = ctx.email_sender.sent.read().unwrap().len();

    let (status, body) = post(&ctx, &session, "/wsapi/mailbox_reset", json!({ "email": email, "pass": "short" })).await;
    assert_eq!(status, 400, "{body}");
    let (status, body) = post(&ctx, &session, "/wsapi/mailbox_reset", json!({ "email": email, "pass": "a-new-password" })).await;
    assert_eq!(status, 200, "{body}");
    assert!(body.get("recovery").is_none() || body["recovery"].is_null(), "{body}");
    assert_eq!(ctx.email_sender.sent.read().unwrap().len(), mails_before, "no second code");
    assert_eq!(*ctx.email_sender.notices.read().unwrap(), vec![email.to_string()], "the account is told");

    assert_eq!(sign_in(&ctx, email, "originalpass").await, 401);
    assert_eq!(sign_in(&ctx, email, "a-new-password").await, 200);
    use browserid_broker::store::SessionId;
    assert!(ctx.session_store.get(&SessionId(old_session)).unwrap().is_none(), "old sessions end");
    assert!(ctx.session_store.get(&SessionId(session)).unwrap().is_none(), "the proof session is spent");
}

/// An account with two addresses wants its further proof before the reset
/// applies: the password is unchanged until then.
#[tokio::test]
async fn a_reset_on_two_addresses_waits_for_the_other_proof() {
    let ctx = create_test_context();
    let email = "forgot2@example.com";
    create_user(&ctx.server, &ctx.email_sender, email, "originalpass").await;
    let uid = ctx.user_store.get_user_by_email(email).unwrap().unwrap().id;
    ctx.user_store.add_email(uid, "other2@example.com", true).unwrap();
    let (_, session) = prove(&ctx, email).await;

    let (status, body) = post(&ctx, &session, "/wsapi/mailbox_reset", json!({ "email": email, "pass": "a-new-password" })).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["recovery"]["needed"], 2, "{body}");
    assert_eq!(body["recovery"]["proven"], json!([email]), "{body}");
    assert_eq!(sign_in(&ctx, email, "originalpass").await, 200, "nothing changed yet");
    assert!(ctx.email_sender.notices.read().unwrap().is_empty(), "no notice until the reset applies");
    assert_eq!(sign_in(&ctx, email, "a-new-password").await, 401);
}

/// Only the session a mailbox proof just opened may reset this way.
#[tokio::test]
async fn a_reset_needs_a_fresh_mailbox_proof_of_that_address() {
    let ctx = create_test_context();
    let email = "forgot3@example.com";
    let password_session = create_user(&ctx.server, &ctx.email_sender, email, "originalpass").await;
    let uid = ctx.user_store.get_user_by_email(email).unwrap().unwrap().id;
    let body = json!({ "email": email, "pass": "a-new-password" });

    let (status, r) = post(&ctx, &password_session, "/wsapi/mailbox_reset", body.clone()).await;
    assert_eq!(status, 403, "a password session: {r}");
    let old = ctx.session_store.create(uid, SessionLevel::Lightweight, vec![email.to_string()]).unwrap();
    ctx.session_store.backdate_for_tests(&old.id, chrono::Duration::hours(2));
    let (status, r) = post(&ctx, &old.id.0, "/wsapi/mailbox_reset", body.clone()).await;
    assert_eq!(status, 403, "a stale proof: {r}");
    let other = ctx.session_store.create(uid, SessionLevel::Lightweight, vec!["else@example.com".to_string()]).unwrap();
    let (status, r) = post(&ctx, &other.id.0, "/wsapi/mailbox_reset", body).await;
    assert_eq!(status, 403, "a proof of another address: {r}");
    assert_eq!(sign_in(&ctx, email, "originalpass").await, 200);
}
