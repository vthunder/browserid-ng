//! Unified sign-in code — the dialog's SMTP escape hatch (browserid-ng-dw35).
//!
//! The cold sign-in dialog cannot know whether an address has an account
//! (that knowledge was the M7 enumeration oracle), so its "email me a code"
//! path stages ONE flow that works either way: the user picks a password and
//! receives a mailed code; completion then creates the account or resets the
//! existing password — the existence branch runs server-side, after the
//! mailbox proof, where distinguishing the two leaks nothing. Both staging
//! outcomes return byte-identical responses.

use std::sync::Arc;

use axum::extract::State;
use axum::Json;
use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::crypto::{generate_verification_code, hash_password};
use crate::email::EmailSender;
use crate::error::BrokerError;
use crate::state::AppState;
use crate::store::{
    EmailType, PendingVerification, ProofMethod, RecoveryAttempt, SessionStore, UserId, UserStore, VerificationType,
};

/// A recovery attempt waits this long for its remaining proofs.
const RECOVERY_SECONDS: i64 = 30 * 60;

/// Minimum password length (same as original Persona)
const MIN_PASSWORD_LENGTH: usize = 8;
/// Maximum password length (same as original Persona)
const MAX_PASSWORD_LENGTH: usize = 80;

/// Per-client-IP cap on stagings (M7 cross-cutting): the per-address cooldown
/// bounds bombing one mailbox; this bounds one client spraying many addresses.
/// Fixed window, auto-resets — same shape as the login throttle (bean ytjn).
const STAGE_MAX_PER_IP: u32 = 10;
const STAGE_WINDOW: std::time::Duration = std::time::Duration::from_secs(3600);

#[derive(Deserialize)]
pub struct StageSigninCodeRequest {
    pub email: String,
    pub pass: String,
}

#[derive(Serialize)]
pub struct SigninCodeResponse {
    pub success: bool,
    /// The reset needs more identity proofs first (bean yz4y): continue at
    /// `/wsapi/recovery_proofs` with this.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery: Option<RecoveryInfo>,
}

#[derive(Serialize, Clone)]
pub struct RecoveryInfo {
    pub id: String,
    /// Masked addresses still to prove.
    pub hints: Vec<String>,
    pub proven: Vec<String>,
    pub needed: u32,
}

/// POST /wsapi/stage_signin_code
/// Stage the unified code: hash the chosen password into the pending record
/// and mail a 6-digit code. Identical response whether or not the address has
/// an account — the only difference is the pending record's `user_id`, which
/// never leaves the server.
pub async fn stage_signin_code<U, S, E>(
    State(state): State<Arc<AppState<U, S, E>>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<StageSigninCodeRequest>,
) -> Result<Json<SigninCodeResponse>, BrokerError>
where
    U: UserStore,
    S: SessionStore,
    E: EmailSender,
{
    if req.pass.len() < MIN_PASSWORD_LENGTH {
        return Err(BrokerError::PasswordTooShort);
    }
    if req.pass.len() > MAX_PASSWORD_LENGTH {
        return Err(BrokerError::PasswordTooLong);
    }

    // Per-IP window BEFORE any account-dependent work, counted on every
    // attempt — throttling must not itself become an existence signal.
    // Skipped in dev/test mode (the whole local test suite shares one IP);
    // the per-address cooldown below still applies there.
    if !state.test_endpoints_enabled {
        let mut attempts = state.signin_code_attempts.write().unwrap();
        let now = std::time::Instant::now();
        attempts.retain(|_, (start, _)| now.duration_since(*start) < STAGE_WINDOW);
        let ip = super::auth::client_ip(&headers);
        let entry = attempts.entry(ip).or_insert((now, 0));
        if entry.1 >= STAGE_MAX_PER_IP {
            return Err(BrokerError::EmailRateLimited(
                STAGE_WINDOW.as_secs() as i64 - now.duration_since(entry.0).as_secs() as i64,
            ));
        }
        entry.1 += 1;
    }

    // The SMTP loop only proves ownership where the mailbox is the authority
    // (browserid-ng-tsqk). Domain-level check — no account dependence.
    super::email::require_smtp_authority(&state, &req.email).await?;

    // One code email per address per cooldown (anti email-bombing).
    if let Err(secs) = state.throttle_email(&req.email, "signin_code").await {
        return Err(BrokerError::EmailRateLimited(secs));
    }

    let password_hash =
        hash_password(&req.pass).map_err(|e| BrokerError::Internal(e.to_string()))?;

    // Existence decides only what completion will do; every other step —
    // and the response — is the same on both branches.
    let user_id = state
        .user_store
        .get_user_by_email(&req.email)?
        .map(|u| u.id);

    let code = generate_verification_code();
    state.user_store.create_pending(PendingVerification {
        secret: code.clone(),
        email: req.email.clone(),
        user_id,
        password_hash: Some(password_hash),
        verification_type: VerificationType::SigninCode,
        created_at: Utc::now(),
    })?;

    state
        .email_sender
        .send_verification(&req.email, &code)
        .map_err(BrokerError::Internal)?;

    Ok(Json(SigninCodeResponse { success: true, recovery: None }))
}

#[derive(Deserialize)]
pub struct CompleteSigninCodeRequest {
    /// Target email the code was issued to — binds the guess to one pending
    /// record so the code space can't be walked globally (audit C1).
    pub email: String,
    pub token: String,
}

/// POST /wsapi/complete_signin_code
/// The mailed code proves the mailbox; now resolve existence server-side.
/// New address → create the account with the staged password. Existing
/// address → this is a password reset, with the reset path's full fences
/// (kgb9 sibling re-verification, H2 session eviction). Either way the
/// account ends up password-backed with the staged password, so the dialog
/// follows up with a normal authenticate_user — no session is minted here
/// and the response does not say which branch ran.
pub async fn complete_signin_code<U, S, E>(
    State(state): State<Arc<AppState<U, S, E>>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<CompleteSigninCodeRequest>,
) -> Result<Json<SigninCodeResponse>, BrokerError>
where
    U: UserStore,
    S: SessionStore,
    E: EmailSender,
{
    // Per-IP cap first (one client spraying many addresses), then the code
    // check with the brute-force guard (binds the guess to one record,
    // burns after N wrong tries; expiry enforced inside).
    let pending = super::code_guard::complete_from_ip(
        &state,
        &headers,
        &req.email,
        VerificationType::SigninCode,
        &req.token,
    )?;

    let password_hash = pending
        .password_hash
        .clone()
        .ok_or(BrokerError::InvalidVerificationCode)?;

    let mut recovery = None;
    match pending.user_id {
        None => {
            // No account at staging time. Guard against one having appeared
            // since (e.g. a parallel create flow) — that turns this into the
            // reset branch, never a duplicate account.
            match state.user_store.get_user_by_email(&pending.email)? {
                Some(user) => recovery = begin_reset(&state, user.id, &pending.email, password_hash.clone())?,
                None => {
                    let user_id = state.user_store.create_user(&password_hash)?;
                    state.user_store.add_email(user_id, &pending.email, true)?;
                }
            }
        }
        Some(user_id) => recovery = begin_reset(&state, user_id, &pending.email, password_hash.clone())?,
    }

    state.user_store.delete_pending(&pending.secret)?;

    // The code was redeemed — the anti-bombing cooldown has served its
    // purpose, so a legitimate follow-up staging (another reset moments
    // later) isn't blocked. Unredeemed codes keep the cooldown.
    state.clear_email_throttle(&pending.email).await;

    Ok(Json(SigninCodeResponse { success: true, recovery }))
}

/// The proofs a reset wants (registry-api-v1 §5.2.7 `proofs`, capped by
/// the identity count): the mailbox code is one.
fn reset_needed<U: UserStore, S: SessionStore, E: EmailSender>(state: &AppState<U, S, E>, user_id: UserId) -> Result<u32, BrokerError> {
    let policy = crate::account_auth::account_policy(state.user_store.as_ref(), user_id)?;
    let identities = crate::account_auth::identity_count(state.user_store.as_ref(), user_id)?;
    Ok(policy.proofs.unwrap_or(browserid_registrar::policy::BASELINE_PROOFS).min(identities.max(1)))
}

fn masked_hints<U: UserStore, S: SessionStore, E: EmailSender>(state: &AppState<U, S, E>, user_id: UserId, proven: &[String]) -> Result<Vec<String>, BrokerError> {
    Ok(crate::membership::roster(state.user_store.as_ref(), user_id)?
        .into_iter()
        .filter(|(i, s)| *s == "active" && !proven.iter().any(|p| p.eq_ignore_ascii_case(i)))
        .map(|(i, _)| super::registry_login::mask_address(&i))
        .collect())
}

/// The existing-account branch: a reset is one ceremony that meets the
/// account's proof bar before anything changes (bean yz4y). The mailbox
/// code is the first proof; when it is the only one wanted (a single-
/// identity account, or a policy asking for one), the reset applies now.
/// Otherwise a recovery attempt records it and the client continues with
/// presentations at `/wsapi/recovery_proofs`.
fn begin_reset<U, S, E>(
    state: &AppState<U, S, E>,
    user_id: UserId,
    email: &str,
    password_hash: String,
) -> Result<Option<RecoveryInfo>, BrokerError>
where
    U: UserStore,
    S: SessionStore,
    E: EmailSender,
{
    let proven = vec![email.to_lowercase()];
    let needed = reset_needed(state, user_id)?;
    if proven.len() as u32 >= needed {
        apply_reset(state, user_id, &password_hash, &proven)?;
        return Ok(None);
    }
    let id = crate::crypto::generate_salt_b64() + &crate::crypto::generate_salt_b64();
    let now = Utc::now();
    state.user_store.create_recovery(RecoveryAttempt {
        id: id.clone(),
        user_id,
        email: email.to_lowercase(),
        password_hash,
        proven: proven.clone(),
        created_at: now,
        expires_at: now + chrono::Duration::seconds(RECOVERY_SECONDS),
    })?;
    tracing::info!(needed, "reset: waiting for more identity proofs");
    Ok(Some(RecoveryInfo { hints: masked_hints(state, user_id, &proven)?, id, proven, needed }))
}

/// The parent identity an agent row derives from: its recorded parent,
/// else the address before the `+tag`.
fn agent_parent(e: &crate::store::Email) -> Option<String> {
    if let Some(p) = &e.parent_email {
        return Some(p.to_lowercase());
    }
    let (local, domain) = browserid_core::identity::email_parts(&e.email)?;
    let base = local.split('+').next()?;
    Some(format!("{base}@{domain}").to_lowercase())
}

/// What a completed reset does (draft, "Reset the password"): the new
/// password; every plain mailbox not proven in this ceremony unverified;
/// agent identities of unproven parents unverified until the parent is
/// re-proven; every browser session ended and every login key revoked, so
/// each device passes the add-a-device bar again.
pub(super) fn apply_reset<U, S, E>(
    state: &AppState<U, S, E>,
    user_id: UserId,
    password_hash: &str,
    proven: &[String],
) -> Result<(), BrokerError>
where
    U: UserStore,
    S: SessionStore,
    E: EmailSender,
{
    state.user_store.update_password(user_id, password_hash)?;
    let is_proven = |e: &str| proven.iter().any(|p| p.eq_ignore_ascii_case(e));
    for e in state.user_store.list_emails(user_id)? {
        match e.email_type {
            EmailType::Secondary if e.proof == ProofMethod::Smtp => {
                if is_proven(&e.email) { state.user_store.verify_email(&e.email)?; }
                else { state.user_store.unverify_email(&e.email)?; }
            }
            EmailType::Agent => {
                let parent_ok = agent_parent(&e).is_some_and(|p| is_proven(&p));
                if !parent_ok { state.user_store.unverify_email(&e.email)?; }
            }
            _ => {}
        }
    }
    // Session eviction (audit H2) and every login key (draft): a reset is
    // the recovery path, so it cuts off whoever already holds a device.
    state.session_store.delete_by_user(user_id)?;
    for k in state.user_store.list_login_certs(user_id)? {
        if k.revoked_at.is_none() {
            state.user_store.revoke_login_cert(user_id, k.id)?;
        }
        state.user_store.end_sessions_on_login_key(user_id, k.id).ok();
    }
    // Every address on the account hears of it: a reset proved through a
    // sign-in elsewhere (Google) leaves nothing in the inbox otherwise.
    for e in state.user_store.list_emails(user_id)? {
        if e.email_type == EmailType::Agent {
            continue; // lands in the mailbox its parent address already covers
        }
        if let Err(err) = state.email_sender.send_password_changed(&e.email) {
            tracing::warn!(identity = %crate::crypto::log_id(&e.email), "reset notice not sent: {err}");
        }
    }
    tracing::info!(proofs = proven.len(), "reset: applied");
    Ok(())
}

/// Re-verify the agent identities that derive from `parent` (it was just
/// re-proven at its issuer; they were unverified with it by a reset).
pub(super) fn reverify_agents_of<U: UserStore>(store: &U, user_id: UserId, parent: &str) -> Result<(), BrokerError> {
    for e in store.list_emails(user_id)? {
        if e.email_type == EmailType::Agent && !e.verified && agent_parent(&e).is_some_and(|p| p.eq_ignore_ascii_case(parent)) {
            store.verify_email(&e.email)?;
        }
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct RecoveryProofsRequest {
    pub id: String,
    pub presentations: Vec<String>,
}

#[derive(Serialize)]
pub struct RecoveryProofsResponse {
    pub success: bool,
    /// The reset applied.
    pub reset: bool,
    pub hints: Vec<String>,
    pub proven: Vec<String>,
    pub needed: u32,
}

/// POST /wsapi/recovery_proofs — presentations for this origin's own
/// audience, one per identity; the reset applies when enough distinct
/// identities are proven.
pub async fn recovery_proofs<U, S, E>(
    State(state): State<Arc<AppState<U, S, E>>>,
    Json(req): Json<RecoveryProofsRequest>,
) -> Result<Json<RecoveryProofsResponse>, BrokerError>
where
    U: UserStore,
    S: SessionStore,
    E: EmailSender,
{
    let rec = state
        .user_store
        .get_recovery(&req.id)?
        .filter(|r| r.expires_at > Utc::now())
        .ok_or(BrokerError::InvalidVerificationCode)?;
    let fresh = super::registry_login::proven_identities(&state, rec.user_id, &req.presentations).await?;
    let mut proven = rec.proven.clone();
    for p in fresh {
        if !proven.iter().any(|x| x.eq_ignore_ascii_case(&p)) {
            proven.push(p);
        }
    }
    let needed = reset_needed(&state, rec.user_id)?;
    if proven.len() as u32 >= needed {
        apply_reset(&state, rec.user_id, &rec.password_hash, &proven)?;
        state.user_store.delete_recovery(&rec.id)?;
        return Ok(Json(RecoveryProofsResponse { success: true, reset: true, hints: vec![], proven, needed }));
    }
    state.user_store.set_recovery_proven(&rec.id, &proven)?;
    let hints = masked_hints(&state, rec.user_id, &proven)?;
    Ok(Json(RecoveryProofsResponse { success: true, reset: false, hints, proven, needed }))
}


// ---------------------------------------------------------------------------
// A mailed code as proof of a plain mailbox (bean zjyw)
// ---------------------------------------------------------------------------
//
// The cold dialog's first step for a plain-mailbox address: no password is
// chosen. A correct code proves the mailbox, and what happens next is
// decided server-side, after the proof:
//
// - no account holds the address: a passwordless account is made;
// - the account's add-a-device rule is met by this one proof (its only
//   address; or a policy asking for one proof): the device may be
//   enrolled, password or not;
// - otherwise nothing is issued. The person enrols another way (password,
//   approval from an enrolled device), resets, or moves the address to a
//   new account (`mailbox_transfer`).
//
// The session opened here is an identity session for the one address. The
// broker issues certs for the address on it only through the one-time grant
// recorded when the rule is met (`/device/issue`).

/// How long a mailbox proof stays good for `mailbox_transfer`.
const MAILBOX_PROOF_SECONDS: i64 = 30 * 60;

#[derive(Deserialize)]
pub struct StageMailboxCodeRequest {
    pub email: String,
}

#[derive(Serialize)]
pub struct MailboxProofResponse {
    pub success: bool,
    /// Whether this proof also met the account's add-a-device rule. Certs
    /// for the address may be issued to this browser either way; when this
    /// is false the wallet still has to add the browser to the account.
    pub enrolled: bool,
    /// The account holding the address, when `enrolled` is false: what the
    /// add-a-device step names (`/api/v1/approvals`, `/wsapi/registry_login`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// Whether that account has a password (so the client offers it).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_password: Option<bool>,
}

/// The per-client-IP staging window shared by both code lanes.
fn stage_ip_window<U: UserStore, S: SessionStore, E: EmailSender>(
    state: &AppState<U, S, E>,
    headers: &axum::http::HeaderMap,
) -> Result<(), BrokerError> {
    if state.test_endpoints_enabled {
        return Ok(());
    }
    let mut attempts = state.signin_code_attempts.write().unwrap();
    let now = std::time::Instant::now();
    attempts.retain(|_, (start, _)| now.duration_since(*start) < STAGE_WINDOW);
    let ip = super::auth::client_ip(headers);
    let entry = attempts.entry(ip).or_insert((now, 0));
    if entry.1 >= STAGE_MAX_PER_IP {
        return Err(BrokerError::EmailRateLimited(
            STAGE_WINDOW.as_secs() as i64 - now.duration_since(entry.0).as_secs() as i64,
        ));
    }
    entry.1 += 1;
    Ok(())
}

/// POST /wsapi/stage_mailbox_code
/// Mail a code to a plain-mailbox address. The response is the same whether
/// or not an account holds it.
pub async fn stage_mailbox_code<U, S, E>(
    State(state): State<Arc<AppState<U, S, E>>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<StageMailboxCodeRequest>,
) -> Result<Json<SigninCodeResponse>, BrokerError>
where
    U: UserStore,
    S: SessionStore,
    E: EmailSender,
{
    stage_ip_window(&state, &headers)?;
    super::email::require_smtp_authority(&state, &req.email).await?;
    // Its own cooldown scope: someone who is mailed this code and then
    // chooses "forgot my password" must not be held up by it.
    if let Err(secs) = state.throttle_email(&req.email, "mailbox_code").await {
        return Err(BrokerError::EmailRateLimited(secs));
    }
    let code = generate_verification_code();
    state.user_store.create_pending(PendingVerification {
        secret: code.clone(),
        email: req.email.clone(),
        user_id: None,
        password_hash: None,
        verification_type: VerificationType::MailboxProof,
        created_at: Utc::now(),
    })?;
    state
        .email_sender
        .send_verification(&req.email, &code)
        .map_err(BrokerError::Internal)?;
    Ok(Json(SigninCodeResponse { success: true, recovery: None }))
}

/// The address's record must be a plain mailbox (not an agent identity, not
/// a bridged or primary address) for a mailed code to speak for it.
fn plain_mailbox<U: UserStore>(store: &U, user_id: UserId, email: &str) -> Result<bool, BrokerError> {
    Ok(store.list_emails(user_id)?.iter().any(|e| {
        e.email.eq_ignore_ascii_case(email) && e.email_type == EmailType::Secondary && e.proof == ProofMethod::Smtp
    }))
}

/// POST /wsapi/complete_mailbox_code
/// The code proves the mailbox. Opens an identity session for the address
/// (replacing any session this browser had) and says whether the proof
/// enrols the device.
pub async fn complete_mailbox_code<U, S, E>(
    State(state): State<Arc<AppState<U, S, E>>>,
    cookies: tower_cookies::Cookies,
    headers: axum::http::HeaderMap,
    Json(req): Json<CompleteSigninCodeRequest>,
) -> Result<Json<MailboxProofResponse>, BrokerError>
where
    U: UserStore,
    S: SessionStore,
    E: EmailSender,
{
    let pending = super::code_guard::complete_from_ip(
        &state,
        &headers,
        &req.email,
        VerificationType::MailboxProof,
        &req.token,
    )?;
    state.user_store.delete_pending(&pending.secret)?;
    state.clear_email_throttle(&pending.email).await;
    let email = pending.email.to_lowercase();
    let store = state.user_store.as_ref();

    let (user_id, enrolled) = match store.get_user_by_email(&email)? {
        None => {
            let user_id = store.create_user_no_password()?;
            store.add_email(user_id, &email, true)?;
            (user_id, true)
        }
        Some(user) => {
            // An address last proved by a Google sign-in, at a domain where
            // a mailed code is also good (the code could only be staged
            // there): the mailbox is proved again, by mail this time. The
            // record follows the proof, and what was issued under the
            // Google proof stops working.
            let google_proven = store.list_emails(user.id)?.iter().any(|e| {
                e.email.eq_ignore_ascii_case(&email) && e.email_type == EmailType::Secondary && e.proof == ProofMethod::Oidc
            });
            if google_proven {
                super::email::require_smtp_authority(&state, &email).await?;
                store.set_email_proof(&email, ProofMethod::Smtp, None)?;
                store.revoke_user_stale_class_certs(user.id, &email, ProofMethod::Smtp.as_str())?;
            }
            if !plain_mailbox(store, user.id, &email)? {
                return Err(BrokerError::PolicyRefused("a mailed code does not prove this address".into()));
            }
            // The code proved the mailbox: a fresh verification of the
            // address, and certs for it may be issued (fallback-idp-api-v1
            // §3.2). Whether the proof also adds this browser to the
            // account is the account's add-a-device rule, which the wallet
            // takes up with the registry afterwards.
            store.verify_email(&email)?;
            let met = crate::account_auth::evaluate(store, user.id, &[crate::account_auth::Proof::Identity(email.clone())])?.met;
            (user.id, met)
        }
    };

    let session = state
        .session_store
        .create(user_id, crate::store::SessionLevel::Lightweight, vec![email.clone()])?;
    super::session::set_session_cookie(&cookies, &session.id.0, super::session::cookie_secure(&state.domain));
    state.record_mailbox_grant_for_session(user_id, &email, &session.id.0);
    tracing::info!(enrolled, identity = %crate::crypto::log_id(&email), "mailbox proof");
    let (account, has_password) = if enrolled {
        (None, None)
    } else {
        (Some(store.account_public_id(user_id)?), Some(store.has_password(user_id)?))
    };
    Ok(Json(MailboxProofResponse { success: true, enrolled, account, has_password }))
}

#[derive(Deserialize)]
pub struct MailboxTransferRequest {
    pub email: String,
    pub csrf: String,
}

/// POST /wsapi/mailbox_transfer
/// "Not your account?": the person proved the mailbox moments ago in this
/// session and says the account holding the address is not theirs. The
/// address moves to a new passwordless account (registry-api-v1 §4.1 rule
/// 1): the old account's certs for it stop working, its derived agents and
/// their grants are suspended and held, and the old account is told.
pub async fn mailbox_transfer<U, S, E>(
    State(state): State<Arc<AppState<U, S, E>>>,
    cookies: tower_cookies::Cookies,
    Json(req): Json<MailboxTransferRequest>,
) -> Result<Json<MailboxProofResponse>, BrokerError>
where
    U: UserStore,
    S: SessionStore,
    E: EmailSender,
{
    let session = super::session::get_session_from_cookies(&cookies, state.session_store.as_ref())
        .ok_or(BrokerError::NotAuthenticated)?;
    super::session::require_csrf(&session, &req.csrf)?;
    let email = req.email.to_lowercase();
    let store = state.user_store.as_ref();
    // Only the identity session a mailbox proof just opened: unadmitted,
    // no password shown, this address proven, and recently.
    let fresh_proof = !session.admitted()
        && session.level == crate::store::SessionLevel::Lightweight
        && session.proved(&email)
        && Utc::now() - session.created_at <= chrono::Duration::seconds(MAILBOX_PROOF_SECONDS);
    if !fresh_proof || !plain_mailbox(store, session.user_id, &email)? {
        return Err(BrokerError::PolicyRefused("prove the mailbox again to move this address".into()));
    }
    let from = session.user_id;
    let to = store.create_user_no_password()?;
    store.revoke_user_certs_for_email(from, &email)?;
    crate::membership::transfer_out(store, from, to, &email, crate::membership::LeaveReason::TakenOver)?;
    store.verify_email(&email)?;
    state.session_store.delete(&session.id)?;
    let new_session = state
        .session_store
        .create(to, crate::store::SessionLevel::Lightweight, vec![email.clone()])?;
    super::session::set_session_cookie(&cookies, &new_session.id.0, super::session::cookie_secure(&state.domain));
    state.record_mailbox_grant_for_session(to, &email, &new_session.id.0);
    tracing::info!(identity = %crate::crypto::log_id(&email), "mailbox proof: address moved to a new account");
    Ok(Json(MailboxProofResponse { success: true, enrolled: true, account: None, has_password: None }))
}

#[derive(Deserialize)]
pub struct MailboxAdmitRequest {
    pub email: String,
    /// A one-time login token the add-a-device step just earned on this
    /// account: approval from an enrolled device, or the password.
    pub login: String,
    pub csrf: String,
}

#[derive(Serialize)]
pub struct MailboxAdmitResponse {
    pub success: bool,
    /// A fresh login token carrying the same method, for the registry login
    /// that follows issuance.
    pub login: String,
}

/// POST /wsapi/mailbox_admit
/// The mailbox was proven by code in this session, and the add-a-device
/// step has now been passed another way (the token). The address may be
/// issued to this browser once. The token presented is spent; a new one
/// with the same method goes back so the registry can enrol the login key
/// as it would have.
pub async fn mailbox_admit<U, S, E>(
    State(state): State<Arc<AppState<U, S, E>>>,
    cookies: tower_cookies::Cookies,
    Json(req): Json<MailboxAdmitRequest>,
) -> Result<Json<MailboxAdmitResponse>, BrokerError>
where
    U: UserStore,
    S: SessionStore,
    E: EmailSender,
{
    let session = super::session::get_session_from_cookies(&cookies, state.session_store.as_ref())
        .ok_or(BrokerError::NotAuthenticated)?;
    super::session::require_csrf(&session, &req.csrf)?;
    let email = req.email.to_lowercase();
    let store = state.user_store.as_ref();
    let refused = || BrokerError::PolicyRefused("login_rejected".into());
    let fresh_proof = session.proved(&email)
        && Utc::now() - session.created_at <= chrono::Duration::seconds(MAILBOX_PROOF_SECONDS);
    if !fresh_proof || !plain_mailbox(store, session.user_id, &email)? {
        return Err(refused());
    }
    let hash = browserid_registrar::session::b64url_sha256_pub(req.login.trim().as_bytes());
    let token = store.take_login_token(&hash)?.ok_or_else(refused)?;
    if token.user_id != session.user_id || token.expires_at < Utc::now() {
        return Err(refused());
    }
    // The device is being added to the account and the mailbox was just
    // proven: a fresh verification of the address.
    store.verify_email(&email)?;
    state.record_mailbox_grant_for_session(session.user_id, &email, &session.id.0);
    let outcome = crate::account_auth::Outcome { met: true, method: token.method.clone(), detail: token.detail.clone() };
    let login = crate::account_auth::mint_login_token(store, session.user_id, &outcome)?;
    tracing::info!(method = %token.method, identity = %crate::crypto::log_id(&email), "mailbox proof: device admitted");
    Ok(Json(MailboxAdmitResponse { success: true, login }))
}

#[derive(Deserialize)]
pub struct MailboxResetRequest {
    pub email: String,
    /// The new password.
    pub pass: String,
    pub csrf: String,
}

/// POST /wsapi/mailbox_reset
/// "Forgot your password?" from the add-this-browser step: the mailbox was
/// proven by code moments ago in this session, so the reset starts from
/// that proof instead of mailing a second code. From here it is the same
/// reset as `complete_signin_code`: it applies now when the one proof is
/// all the account asks for, and otherwise waits for the further proofs at
/// `/wsapi/recovery_proofs`. No session survives an applied reset, this one
/// included; the client signs in with the new password.
pub async fn mailbox_reset<U, S, E>(
    State(state): State<Arc<AppState<U, S, E>>>,
    cookies: tower_cookies::Cookies,
    Json(req): Json<MailboxResetRequest>,
) -> Result<Json<SigninCodeResponse>, BrokerError>
where
    U: UserStore,
    S: SessionStore,
    E: EmailSender,
{
    let session = super::session::get_session_from_cookies(&cookies, state.session_store.as_ref())
        .ok_or(BrokerError::NotAuthenticated)?;
    super::session::require_csrf(&session, &req.csrf)?;
    if req.pass.len() < MIN_PASSWORD_LENGTH {
        return Err(BrokerError::PasswordTooShort);
    }
    if req.pass.len() > MAX_PASSWORD_LENGTH {
        return Err(BrokerError::PasswordTooLong);
    }
    let email = req.email.to_lowercase();
    let store = state.user_store.as_ref();
    let fresh_proof = !session.admitted()
        && session.level == crate::store::SessionLevel::Lightweight
        && session.proved(&email)
        && Utc::now() - session.created_at <= chrono::Duration::seconds(MAILBOX_PROOF_SECONDS);
    // The address was proved in this session moments ago, by a mailed code
    // or by a bridge sign-in that shows control of the mailbox.
    let proved_mailbox = store.list_emails(session.user_id)?.iter().any(|e| {
        e.email.eq_ignore_ascii_case(&email)
            && e.email_type == EmailType::Secondary
            && matches!(e.proof, ProofMethod::Smtp | ProofMethod::Oidc)
    });
    if !fresh_proof || !proved_mailbox {
        return Err(BrokerError::PolicyRefused("prove the mailbox again to reset the password".into()));
    }
    let password_hash = hash_password(&req.pass).map_err(|e| BrokerError::Internal(e.to_string()))?;
    let recovery = begin_reset(&state, session.user_id, &email, password_hash)?;
    // The proof is spent on the reset either way.
    state.session_store.delete(&session.id).ok();
    tracing::info!(waiting = recovery.is_some(), identity = %crate::crypto::log_id(&email), "mailbox proof: password reset");
    Ok(Json(SigninCodeResponse { success: true, recovery }))
}
