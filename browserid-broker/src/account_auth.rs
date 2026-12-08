//! Account authentication (bean noqd; docs/plans/2026-09-14-account-
//! authentication-policy-draft.md): the one place that decides whether
//! what a ceremony collected lets a device into the account, and mints
//! the login-page token that carries that decision to the registry.
//!
//! Both of the broker's doors call in here: the registry login page's
//! backend (`/wsapi/registry_login`) today, and the fallback IdP's
//! ceremony page once issuer and registry share the check (bean 73ok).
//! The policy itself lives in `browserid_registrar::policy`; this module
//! only gathers the facts the broker knows (the account's identity count,
//! its stored policy) and applies them.

use chrono::{Duration, Utc};

use browserid_registrar::policy::{self, AccountPolicy, Facts};

use crate::error::BrokerError;
use crate::store::{LoginToken, UserId, UserStore};

/// Login-page tokens live this long.
pub const LOGIN_TOKEN_SECONDS: i64 = 300;

/// One thing a ceremony established.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Proof {
    /// The account password was verified.
    Password,
    /// This identity of the account was proven at its issuer.
    Identity(String),
    /// A device already enrolled approved, by the login key with this kid.
    Approval { kid: String },
}

/// What the ceremony amounts to, once the policy is applied.
#[derive(Debug, Clone)]
pub struct Outcome {
    /// The enrol rule is met.
    pub met: bool,
    /// `password` | `proofs` | `approval` — what the enrolled key records.
    pub method: String,
    /// The identities proven (JSON array) or the approving kid.
    pub detail: Option<String>,
}

/// The account's policy as stored (baseline when none).
pub fn account_policy<U: UserStore>(store: &U, user_id: UserId) -> Result<AccountPolicy, BrokerError> {
    Ok(policy::parse(store.get_account_policy(user_id)?.as_deref()))
}

/// The account's addresses that can be proven on their own: the active
/// roster minus derived identities. A derived identity (one with a parent
/// on the account, such as a handle a site issues on the strength of the
/// parent) is obtained by signing in as its parent, so it is neither a
/// second thing to prove nor a second proof.
pub fn independent_identities<U: UserStore>(store: &U, user_id: UserId) -> Result<Vec<String>, BrokerError> {
    let derived: Vec<String> = store
        .list_emails(user_id)?
        .into_iter()
        .filter(|e| e.parent_email.is_some())
        .map(|e| e.email.to_lowercase())
        .collect();
    Ok(crate::membership::roster(store, user_id)?
        .into_iter()
        .filter(|(i, s)| *s == "active" && !derived.contains(&i.to_lowercase()))
        .map(|(i, _)| i.to_lowercase())
        .collect())
}

/// How many identities the account holds for the add-a-device and mint
/// rules: those that can be proven on their own.
pub fn identity_count<U: UserStore>(store: &U, user_id: UserId) -> Result<u32, BrokerError> {
    Ok(independent_identities(store, user_id)?.len() as u32)
}

fn facts_of(proofs: &[Proof], identities: u32) -> Facts {
    let mut f = Facts { identities, ..Default::default() };
    for p in proofs {
        match p {
            Proof::Password => f.password = true,
            Proof::Identity(i) => f.proofs.push(i.to_lowercase()),
            Proof::Approval { .. } => f.approval = true,
        }
    }
    f
}

/// Apply the account's enrol rule to what the ceremony collected.
pub fn evaluate<U: UserStore>(store: &U, user_id: UserId, proofs: &[Proof]) -> Result<Outcome, BrokerError> {
    let p = account_policy(store, user_id)?;
    // Only proofs of independently provable addresses count.
    let independent = independent_identities(store, user_id)?;
    let proofs: Vec<Proof> = proofs
        .iter()
        .filter(|p| match p {
            Proof::Identity(i) => independent.contains(&i.to_lowercase()),
            _ => true,
        })
        .cloned()
        .collect();
    let proofs = &proofs[..];
    let f = facts_of(proofs, independent.len() as u32);
    let req = p.enrol();
    let met = req.met(&f);
    let method = req.enrolled_by(&f).unwrap_or(policy::ENROLLED_BY_PASSWORD).to_string();
    let detail = match method.as_str() {
        policy::ENROLLED_BY_PROOFS => Some(serde_json::to_string(&f.proofs).unwrap_or_else(|_| "[]".into())),
        policy::ENROLLED_BY_APPROVAL => proofs.iter().find_map(|p| match p {
            Proof::Approval { kid } => Some(kid.clone()),
            _ => None,
        }),
        _ => None,
    };
    Ok(Outcome { met, method, detail })
}

/// Mint the one-time login-page token for an outcome that met the rule.
/// The token remembers the method so the registry records it on the key
/// it enrols (§4.2 `enrolled_by`).
pub fn mint_login_token<U: UserStore>(store: &U, user_id: UserId, outcome: &Outcome) -> Result<String, BrokerError> {
    if !outcome.met {
        return Err(BrokerError::PolicyRefused("login_rejected".into()));
    }
    let token = crate::crypto::generate_salt_b64() + &crate::crypto::generate_salt_b64();
    store.create_login_token(LoginToken {
        token_hash: browserid_registrar::session::b64url_sha256_pub(token.as_bytes()),
        user_id,
        expires_at: Utc::now() + Duration::seconds(LOGIN_TOKEN_SECONDS),
        method: outcome.method.clone(),
        detail: outcome.detail.clone(),
    })?;
    Ok(token)
}

/// What a device that holds `key` has proven itself: the identities of
/// the active certs recorded under it (registry-api-v1 §4.2).
pub fn proven_by_key<U: UserStore>(store: &U, user_id: UserId, key_id: u64) -> Result<Vec<String>, BrokerError> {
    let mut out: Vec<String> = Vec::new();
    for c in store.list_device_certs(user_id)? {
        if c.login_key_id == Some(key_id) && c.revoked_at.is_none() && c.expires_at > Utc::now() {
            for i in &c.identities {
                if !i.contains('*') && !out.iter().any(|x| x.eq_ignore_ascii_case(i)) {
                    out.push(i.to_lowercase());
                }
            }
        }
    }
    Ok(out)
}

/// Whether the account's mint rule (§5.2.7) holds for a device asking on
/// its login key to mint `identity` (bean 73ok).
pub fn mint_rule_met<U: UserStore>(
    store: &U,
    user_id: UserId,
    key: &browserid_registrar::models::LoginCertRecord,
    identity: &str,
) -> Result<bool, BrokerError> {
    let p = account_policy(store, user_id)?;
    let f = Facts {
        enrolled: key.is_live(),
        proven: proven_by_key(store, user_id, key.id)?,
        enrolled_by: Some(key.enrolled_by.clone()),
        identities: identity_count(store, user_id)?,
        ..Default::default()
    };
    Ok(p.mint(identity).met(&f))
}

/// The same rule for a cookie session the registry admitted: the login
/// key the session is bound to stands for the device (bean 71vt). An
/// unadmitted session, or one whose key is gone, revoked or expired, does
/// not meet it.
pub fn mint_rule_met_for_session<U: UserStore>(
    store: &U,
    user_id: UserId,
    login_key_id: Option<u64>,
    identity: &str,
) -> Result<bool, BrokerError> {
    let Some(key_id) = login_key_id else { return Ok(false) };
    let Some(key) = store.list_login_certs(user_id)?.into_iter().find(|k| k.id == key_id) else {
        return Ok(false);
    };
    let p = account_policy(store, user_id)?;
    let f = Facts {
        enrolled: key.revoked_at.is_none() && key.expires_at > Utc::now(),
        proven: proven_by_key(store, user_id, key.id)?,
        enrolled_by: Some(key.enrolled_by.clone()),
        identities: identity_count(store, user_id)?,
        ..Default::default()
    };
    Ok(p.mint(identity).met(&f))
}

/// The issuing decision for FedCM, the one surface that can only ever
/// present the cookie: the browser makes the request itself, so no page
/// can sign it (bean 71vt; Dan 2026-12-08: keep FedCM working for an
/// enrolled browser). What the session's own level earns, or, when that
/// asks for a password, what the device earns as an enrolled one (the
/// session is bound to its live login key). Everywhere else an enrolled
/// browser signs the request with the key itself, and the cookie carries
/// only what the session proved.
pub fn authorize_mint_for_session<U: UserStore>(
    store: &U,
    user_id: UserId,
    level: crate::store::SessionLevel,
    login_key_id: Option<u64>,
    rec: &crate::store::Email,
) -> Result<crate::mint::MintDecision, BrokerError> {
    let decision = crate::mint::authorize_mint(rec, level);
    if decision == crate::mint::MintDecision::NeedPassword
        && mint_rule_met_for_session(store, user_id, login_key_id, &rec.email)?
    {
        return Ok(crate::mint::authorize_mint_on_login_key(rec, true));
    }
    Ok(decision)
}

/// The proofs a cookie session amounts to for the identity it just had
/// issued: the password when the session is Full, the identity itself
/// (the ceremony proved it at this issuer). What the ceremony page hands
/// the account-authentication check when the issuer is also the registry.
pub fn proofs_of_session(level: crate::store::SessionLevel, identity: &str) -> Vec<Proof> {
    let mut v = vec![Proof::Identity(identity.to_lowercase())];
    if level == crate::store::SessionLevel::Full {
        v.push(Proof::Password);
    }
    v
}

/// Evaluate and mint in one step: the token, or `login_rejected`.
pub fn login_token_for<U: UserStore>(store: &U, user_id: UserId, proofs: &[Proof]) -> Result<String, BrokerError> {
    let outcome = evaluate(store, user_id, proofs)?;
    mint_login_token(store, user_id, &outcome)
}
