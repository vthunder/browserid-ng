//! Application state for the broker

use std::collections::HashMap;
use std::sync::Arc;

use browserid_core::KeyPair;
use tokio::sync::{OnceCell, RwLock};

use crate::email::EmailSender;
use crate::fallback_fetcher::FallbackFetcher;
use crate::store::{SessionStore, UserStore};

/// Mock primary IdP configuration for testing
#[derive(Debug, Clone)]
pub struct MockPrimaryIdp {
    /// Authentication URL path (e.g., "/browserid/auth")
    pub auth_path: String,
    /// Provisioning URL path (e.g., "/browserid/provision")
    pub prov_path: String,
    /// Base URL for the IdP (e.g., "http://localhost:4000")
    pub base_url: String,
}

/// Shared application state
pub struct AppState<U: UserStore, S: SessionStore, E: EmailSender> {
    /// The broker's signing keypair
    pub keypair: KeyPair,
    /// Every key this issuer currently publishes: the signing key first,
    /// then keys in rotation overlap (the next key before it signs, the
    /// previous one until what it signed has expired). Protocol v2 §3.
    pub issuer_keys: browserid_core::IssuerKeys,
    /// The key statement served in the support document (§3.5).
    pub key_statement: Option<String>,
    /// Contact address for attester notices (§3.1).
    pub contact: Option<String>,
    /// The broker's domain (e.g., "localhost:3000")
    pub domain: String,
    /// User and email storage
    pub user_store: Arc<U>,
    /// Session storage
    pub session_store: Arc<S>,
    /// Email sender
    pub email_sender: Arc<E>,
    /// Lazy-initialized fallback fetcher for DNS-first discovery
    pub fallback_fetcher: OnceCell<Arc<FallbackFetcher>>,
    /// Mock primary IdPs for testing (domain -> config)
    pub mock_primary_idps: RwLock<HashMap<String, MockPrimaryIdp>>,
    /// Whether headless agent provisioning (`/agent/*` + API-key management)
    /// is enabled on this deployment (l8lw). Off by default; the dedicated
    /// agent IdP deployment turns it on.
    pub agent_provisioning_enabled: bool,
    /// Per-user cap on active (non-revoked) agent identities — the sybil
    /// limit that replaces SMTP friction for headless issuance
    pub max_agent_identities_per_user: usize,
    /// Whether the `/wsapi/test/*` helper routes are mounted. These expose raw
    /// verification codes and mock-IdP controls, so they are an account-takeover
    /// primitive in production and MUST stay off there. Off by default; only
    /// dev/test (no real SMTP) turns it on.
    pub test_endpoints_enabled: bool,
    /// Per-address throttle for outbound verification/reset emails: address
    /// (lowercased) -> time of the last send. Bounds email-bombing and code
    /// spam server-side (the client cooldown is only a UX hint).
    pub email_send_times: RwLock<HashMap<String, chrono::DateTime<chrono::Utc>>>,
    /// Origin of the separate static marketing site (e.g.
    /// `https://www.browserid.me`), when the origin split is deployed. When set,
    /// the broker (auth/issuer origin) redirects the public marketing routes
    /// (`/` and the guestbook page) there, keeping keystore/cookies/wsapi on this
    /// origin only. Unset locally → the broker still serves those pages itself.
    pub marketing_url: Option<String>,
    /// Server-side product analytics (the auth-origin funnel). Disabled unless
    /// `POSTHOG_TOKEN` is set. No analytics JS runs on the auth origin; the
    /// funnel is emitted from handlers, PII-safe. See `crate::analytics`.
    pub analytics: crate::analytics::Analytics,
    /// FedCM silent-auto-login consent (browserid-ng-mhyp): session id -> the RP
    /// origins the user opted into SILENT auto-login for. Server-side enforcement:
    /// `/fedcm/assertion` refuses an *auto-selected* (silent) assertion unless the
    /// (session, RP) pair is present. An *interactive* FedCM selection records it;
    /// RP logout (`/fedcm/reset`) clears it. Ephemeral (in-memory) — a restart
    /// forces re-opt-in, which is safe.
    pub fedcm_autologin: RwLock<HashMap<String, std::collections::HashSet<String>>>,
    /// Test override for the registrar's foreign-IdP key discovery (external
    /// warrant requests, §6.6). Production leaves this `None` and gets the
    /// DNSSEC-rooted fallback fetcher.
    pub issuer_resolver_override: Option<Arc<dyn browserid_registrar::IssuerKeyResolver>>,
    /// The one attestor domain whose handle attestations
    /// `complete_handle_claim` accepts (browserid-ng-tsqk) — the bsky
    /// bridge's host, derived from `ATPROTO_BRIDGE_URL`. `None` disables the
    /// route.
    pub handle_attestor: Option<String>,
    /// Test override for the attestor's signing key. Production resolves it
    /// via DNSSEC primary discovery of the attestor domain.
    pub handle_attestor_key_override: Option<browserid_core::PublicKey>,
    /// Redeemed attestation `jti`s, kept until their `exp` (replay guard).
    /// std RwLock: never held across an await.
    pub used_attestation_jtis: std::sync::RwLock<HashMap<String, i64>>,
    /// Claim-time authority hierarchy for no-primary domains
    /// (browserid-ng-tsqk): which proof — atproto OAuth, the SMTP loop, or
    /// none — the fallback demands before issuing. Defaults to disabled
    /// (everything reads as SMTP-provable, the pre-hierarchy behavior);
    /// `main.rs` wires the real bridge + MX probes.
    pub authority: crate::authority::AuthorityChecker,
    /// Cache of verified **foreign** status-list tokens (core §6.4), keyed by
    /// list URI. Populated/refreshed by the fail-closed status check in
    /// `verifier::verify_access_with_dns`; own-list refs never land here
    /// (they are checked authoritatively against the store). std RwLock:
    /// never held across an await.
    pub foreign_status_lists: std::sync::RwLock<HashMap<String, browserid_core::StatusListToken>>,
    /// Per-client-IP password-login throttle (bean ytjn): fixed-window failed-
    /// attempt counts on `/wsapi/authenticate_user`, keyed by client IP so a
    /// brute-forcer is throttled without letting anyone lock out a victim
    /// account. Auto-resets each window (no permanent lockout). std RwLock:
    /// never held across an await.
    pub login_attempts: std::sync::RwLock<HashMap<String, (std::time::Instant, u32)>>,
    /// Per-client-IP throttle on `stage_signin_code` (M7, browserid-ng-8gqm):
    /// the one remaining unauthenticated mail-sender. The per-address cooldown
    /// bounds bombing of ONE mailbox; this bounds one client spraying MANY
    /// addresses. Same fixed-window shape as `login_attempts`; std RwLock:
    /// never held across an await.
    pub signin_code_attempts: std::sync::RwLock<HashMap<String, (std::time::Instant, u32)>>,
    /// Domains already swept in this process, and under which requirement
    /// (`mint::Required::label`): the sweep for a domain whose addresses
    /// are now proved another way runs once, and again if the answer
    /// changes. Issuing enforces the requirement from then on, so nothing
    /// new can need sweeping.
    pub swept_domains: std::sync::RwLock<HashMap<String, &'static str>>,
    /// Whether a domain has its own issuer, as last discovered: issuing and
    /// the access mint ask on every call, and discovery is a DNS round trip.
    /// Only definite answers are kept, for `authority::AUTHORITY_CACHE_SECONDS`.
    pub own_issuer_cache: std::sync::RwLock<HashMap<String, (bool, std::time::Instant)>>,
    /// Per-client-IP cap on verification-code COMPLETION attempts (audit
    /// 2026-11, July C1 residual): the per-target burn in `code_guard`
    /// bounds guesses at one address; this bounds one client spraying many.
    /// Same fixed-window shape; std RwLock: never held across an await.
    pub code_completion_attempts: std::sync::RwLock<HashMap<String, (std::time::Instant, u32)>>,
    /// Hosted-primary tenant key sealing (bean g5qt). `None` = the keystore
    /// secret is not configured; tenant onboarding is refused, everything
    /// else is unaffected.
    pub tenant_keystore: Option<crate::tenant_keys::KeystoreKey>,
    /// Host serving the hosted-primary §7 surface — what tenants' DNS
    /// records name in `host=` (e.g. `idp.browserid.me`; the broker's own
    /// host locally). Used to build the tenant support doc's absolute
    /// status URIs and the generated DNS record text.
    pub idp_host: String,
    /// http(s) wallet origins the ceremony pages may deliver certs to,
    /// beyond the issuer's own origin (fallback-idp-api-v1 §3.1). Loopback
    /// and custom-scheme origins are accepted regardless.
    pub trusted_wallet_origins: Vec<String>,
    /// The deployment's staging broker origins. Handed a hosted domain's
    /// certs only when that domain's admin opted in (bean c64o).
    pub staging_wallet_origins: Vec<String>,
    /// OIDC claim ceremony (browserid-ng-qer8): claim a Google-hosted
    /// mailbox by signing in with Google instead of a mailed code. `None`
    /// (no `OIDC_GOOGLE_CLIENT_ID/SECRET`) keeps the whole bridge inert —
    /// `/oidc/*` refuses and `address_info` never advertises the ceremony.
    pub oidc: Option<crate::oidc::OidcRuntime>,
    /// Live bridge-proof mint grants (browserid-ng-pr3a): (user_id, email) →
    /// the voucher's TTL decision, recorded when a bridge leg (OIDC callback,
    /// handle-claim redemption) completes its proof and CONSUMED (single-use)
    /// by `/device/issue` when the chokepoint delegates to that voucher.
    /// Grants expire in minutes, so "live proof" means this ceremony, not a
    /// session. In-memory like the app's other anti-replay state; std RwLock:
    /// never held across an await.
    pub bridge_mint_grants: std::sync::RwLock<HashMap<(u64, String), BridgeMintGrant>>,
    /// The registrar this broker embeds (registry-api-v1), set once by the
    /// router: the issuer role reaches it to accept a registry session on
    /// `/device/issue` (co-located issuer + registry, bean 73ok).
    pub registrar: std::sync::OnceLock<Arc<browserid_registrar::RegistrarState>>,
}

/// One live bridge proof (browserid-ng-pr3a): the voucher-decided cert TTL
/// plus the grant's own redemption deadline.
#[derive(Debug, Clone)]
pub struct BridgeMintGrant {
    /// Cert TTL the voucher decided for this mint (E2 default ~1 week; a
    /// bridge may vary it per-address or from OAuth hints).
    pub ttl: chrono::Duration,
    /// When the unredeemed grant lapses and the bridge must be re-run.
    pub expires_at: chrono::DateTime<chrono::Utc>,
    /// The broker session that ran the proving ceremony (audit 2026-11
    /// W4-34, Q18 (a)): only it may redeem the grant. `None` = recorded by
    /// a caller with no session (redeemable by `take_bridge_grant` only).
    pub session_id: Option<String>,
}

/// How long a completed bridge proof stays redeemable at `/device/issue`.
pub const BRIDGE_GRANT_WINDOW_SECS: i64 = 600;

/// Default E2 cert TTL when the bridge gives no finer hint (epic shyj:
/// bridge-vouched certs default short — ~1 week, vs 90d for E3).
pub const BRIDGE_DEFAULT_TTL_DAYS: i64 = 7;

/// Lifetime of certs issued on a proof of the address to a device that is
/// not on the account (fallback-idp-api-v1 §3.2): long enough to enrol,
/// and no more. An enrolled device renews on its login key.
pub const UNENROLLED_TTL_HOURS: i64 = 24;

/// Default per-user agent identity quota
pub const DEFAULT_AGENT_QUOTA: usize = 50;

/// Minimum spacing between verification/reset emails to one address.
pub const EMAIL_SEND_COOLDOWN_SECS: i64 = 300;

impl<U: UserStore, S: SessionStore, E: EmailSender> AppState<U, S, E> {
    pub fn new(
        keypair: KeyPair,
        domain: String,
        user_store: U,
        session_store: S,
        email_sender: E,
    ) -> Self {
        let domain_for_idp = domain.clone();
        Self {
            issuer_keys: browserid_core::IssuerKeys::single(keypair.public_key()).expect("mldsa44 signing key"),
            key_statement: None,
            contact: None,
            keypair,
            domain,
            user_store: Arc::new(user_store),
            session_store: Arc::new(session_store),
            email_sender: Arc::new(email_sender),
            fallback_fetcher: OnceCell::new(),
            mock_primary_idps: RwLock::new(HashMap::new()),
            agent_provisioning_enabled: false,
            max_agent_identities_per_user: DEFAULT_AGENT_QUOTA,
            test_endpoints_enabled: false,
            email_send_times: RwLock::new(HashMap::new()),
            marketing_url: None,
            analytics: crate::analytics::Analytics::disabled(),
            fedcm_autologin: RwLock::new(HashMap::new()),
            issuer_resolver_override: None,
            handle_attestor: None,
            handle_attestor_key_override: None,
            used_attestation_jtis: std::sync::RwLock::new(HashMap::new()),
            authority: crate::authority::AuthorityChecker::disabled(),
            foreign_status_lists: std::sync::RwLock::new(HashMap::new()),
            login_attempts: std::sync::RwLock::new(HashMap::new()),
            signin_code_attempts: std::sync::RwLock::new(HashMap::new()),
            swept_domains: std::sync::RwLock::new(HashMap::new()),
            own_issuer_cache: std::sync::RwLock::new(HashMap::new()),
            code_completion_attempts: std::sync::RwLock::new(HashMap::new()),
            tenant_keystore: None,
            idp_host: domain_for_idp,
            trusted_wallet_origins: crate::return_origin::DEFAULT_TRUSTED.iter().map(|s| s.to_string()).collect(),
            staging_wallet_origins: Vec::new(),
            oidc: None,
            bridge_mint_grants: std::sync::RwLock::new(HashMap::new()),
            registrar: std::sync::OnceLock::new(),
        }
    }

    /// Publish `overlap` keys beside the signing key and sign the key
    /// statement naming the whole set. The statement is always signed by
    /// the signing key: when a next key is announced that is the current
    /// (attested) key, and by the time the next key signs it is attested too.
    pub fn publish_issuer_keys(&mut self, overlap: Vec<browserid_core::PublicKey>) -> Result<(), String> {
        let mut keys = vec![self.keypair.public_key()];
        for k in overlap {
            if !keys.contains(&k) {
                keys.push(k);
            }
        }
        let statement = browserid_core::KeyStatement::create(&self.domain, &keys, &self.keypair)
            .map_err(|e| e.to_string())?;
        self.issuer_keys = browserid_core::IssuerKeys::new(keys).map_err(|e| e.to_string())?;
        self.key_statement = Some(statement.encoded().to_string());
        Ok(())
    }

    /// Create AppState with pre-wrapped Arc stores (useful for testing)
    pub fn new_with_arcs(
        keypair: KeyPair,
        domain: String,
        user_store: Arc<U>,
        session_store: Arc<S>,
        email_sender: Arc<E>,
    ) -> Self {
        let domain_for_idp = domain.clone();
        Self {
            issuer_keys: browserid_core::IssuerKeys::single(keypair.public_key()).expect("mldsa44 signing key"),
            key_statement: None,
            contact: None,
            keypair,
            domain,
            user_store,
            session_store,
            email_sender,
            fallback_fetcher: OnceCell::new(),
            mock_primary_idps: RwLock::new(HashMap::new()),
            agent_provisioning_enabled: false,
            max_agent_identities_per_user: DEFAULT_AGENT_QUOTA,
            test_endpoints_enabled: false,
            email_send_times: RwLock::new(HashMap::new()),
            marketing_url: None,
            analytics: crate::analytics::Analytics::disabled(),
            fedcm_autologin: RwLock::new(HashMap::new()),
            issuer_resolver_override: None,
            handle_attestor: None,
            handle_attestor_key_override: None,
            used_attestation_jtis: std::sync::RwLock::new(HashMap::new()),
            authority: crate::authority::AuthorityChecker::disabled(),
            foreign_status_lists: std::sync::RwLock::new(HashMap::new()),
            login_attempts: std::sync::RwLock::new(HashMap::new()),
            signin_code_attempts: std::sync::RwLock::new(HashMap::new()),
            swept_domains: std::sync::RwLock::new(HashMap::new()),
            own_issuer_cache: std::sync::RwLock::new(HashMap::new()),
            code_completion_attempts: std::sync::RwLock::new(HashMap::new()),
            tenant_keystore: None,
            idp_host: domain_for_idp,
            trusted_wallet_origins: crate::return_origin::DEFAULT_TRUSTED.iter().map(|s| s.to_string()).collect(),
            staging_wallet_origins: Vec::new(),
            oidc: None,
            bridge_mint_grants: std::sync::RwLock::new(HashMap::new()),
            registrar: std::sync::OnceLock::new(),
        }
    }

    /// Record a completed bridge proof (pr3a): `/device/issue` may redeem it
    /// once, within [`BRIDGE_GRANT_WINDOW_SECS`], to mint `email`'s certs
    /// with the voucher-decided `ttl`.
    ///
    /// Unbound form: no session owns the grant. The bridge legs record
    /// through [`record_bridge_grant_for_session`] so only the session that
    /// ran the ceremony redeems (W4-34).
    pub fn record_bridge_grant(
        &self,
        user_id: crate::store::UserId,
        email: &str,
        ttl: chrono::Duration,
    ) {
        self.insert_bridge_grant(user_id, email, ttl, None);
    }

    /// Record a completed bridge proof owned by `session_id`: the session
    /// the ceremony ran in. `/device/issue` under any other session of the
    /// account sees no grant (W4-34, Q18 (a)).
    pub fn record_bridge_grant_for_session(
        &self,
        user_id: crate::store::UserId,
        email: &str,
        ttl: chrono::Duration,
        session_id: &str,
    ) {
        self.insert_bridge_grant(user_id, email, ttl, Some(session_id.to_string()));
    }

    /// A mailed code proved a plain mailbox in `session_id` and that proof
    /// meets the account's add-a-device rule (bean zjyw): the one issuance
    /// `/device/issue` may make for it without a password. Same one-time,
    /// short-lived, session-bound record as a bridge grant; the two never
    /// meet, since an address is mailbox-proven or bridge-proven, not both.
    pub fn record_mailbox_grant_for_session(
        &self,
        user_id: crate::store::UserId,
        email: &str,
        session_id: &str,
    ) {
        // The cert lifetime is the issuer's for a broker-vouched address;
        // the grant's own ttl field is not read on this lane.
        self.insert_bridge_grant(user_id, email, chrono::Duration::zero(), Some(session_id.to_string()));
    }

    /// Redeem (consume) the mailbox grant `session_id` earned for `email`.
    pub fn take_mailbox_grant_for_session(
        &self,
        user_id: crate::store::UserId,
        email: &str,
        session_id: &str,
    ) -> bool {
        self.remove_bridge_grant(user_id, email, Some(session_id)).is_some()
    }

    fn insert_bridge_grant(
        &self,
        user_id: crate::store::UserId,
        email: &str,
        ttl: chrono::Duration,
        session_id: Option<String>,
    ) {
        let now = chrono::Utc::now();
        let mut grants = self.bridge_mint_grants.write().unwrap();
        grants.retain(|_, g| g.expires_at > now);
        grants.insert(
            (user_id.0, email.to_lowercase()),
            BridgeMintGrant {
                ttl,
                expires_at: now + chrono::Duration::seconds(BRIDGE_GRANT_WINDOW_SECS),
                session_id,
            },
        );
    }

    /// Redeem (consume) a live bridge grant for `(user_id, email)`, returning
    /// the voucher-decided TTL. `None` = no live proof; the bridge must run.
    /// Redeems only an UNBOUND grant; a grant owned by a session needs
    /// [`take_bridge_grant_for_session`]. (Signature kept for callers that
    /// redeem outside a cookie session.)
    pub fn take_bridge_grant(
        &self,
        user_id: crate::store::UserId,
        email: &str,
    ) -> Option<chrono::Duration> {
        self.remove_bridge_grant(user_id, email, None)
    }

    /// Redeem (consume) the live bridge grant for `(user_id, email)` from the
    /// session that proved it. An unbound grant is redeemable too; a grant
    /// owned by another session stays put and `None` is returned.
    pub fn take_bridge_grant_for_session(
        &self,
        user_id: crate::store::UserId,
        email: &str,
        session_id: &str,
    ) -> Option<chrono::Duration> {
        self.remove_bridge_grant(user_id, email, Some(session_id))
    }

    fn remove_bridge_grant(
        &self,
        user_id: crate::store::UserId,
        email: &str,
        session_id: Option<&str>,
    ) -> Option<chrono::Duration> {
        let now = chrono::Utc::now();
        let mut grants = self.bridge_mint_grants.write().unwrap();
        grants.retain(|_, g| g.expires_at > now);
        let key = (user_id.0, email.to_lowercase());
        let owned_by_caller = match (grants.get(&key)?.session_id.as_deref(), session_id) {
            (None, _) => true,
            (Some(owner), Some(caller)) => owner == caller,
            (Some(_), None) => false,
        };
        if !owned_by_caller {
            return None;
        }
        grants.remove(&key).map(|g| g.ttl)
    }

    /// Register a mock primary IdP for testing
    /// The issuer's own origin for host `domain` (its first-party dialog),
    /// used as an always-accepted `return_origin`.
    pub fn own_origin(domain: &str) -> String {
        browserid_registrar::consent::public_origin(domain)
    }

    /// Accepted-origin check for the ceremony's `return_origin`, for the
    /// issuer reached at `domain` (the broker's own or the hosted-IdP host).
    pub fn return_origin_accepted(&self, raw: &str, domain: &str) -> bool {
        crate::return_origin::is_accepted(raw, &Self::own_origin(domain), &self.trusted_wallet_origins)
    }

    /// Whether `raw` is one of the deployment's staging broker origins: an
    /// http(s) origin on that list, and nothing else.
    pub fn is_staging_origin(&self, raw: &str) -> bool {
        let raw = raw.trim().strip_suffix('/').unwrap_or(raw.trim());
        self.staging_wallet_origins.iter().any(|o| o.eq_ignore_ascii_case(raw))
    }

    /// The advertised `wallet-origins` list: own origin + configured.
    pub fn wallet_origins(&self, domain: &str) -> Vec<String> {
        let mut v = vec![Self::own_origin(domain)];
        for o in &self.trusted_wallet_origins {
            if !v.iter().any(|x| x.eq_ignore_ascii_case(o)) {
                v.push(o.clone());
            }
        }
        v
    }

    pub async fn register_mock_primary_idp(&self, domain: String, config: MockPrimaryIdp) {
        self.mock_primary_idps.write().await.insert(domain, config);
    }

    /// Get mock primary IdP config if registered
    pub async fn get_mock_primary_idp(&self, domain: &str) -> Option<MockPrimaryIdp> {
        self.mock_primary_idps.read().await.get(domain).cloned()
    }

    /// Clear all mock primary IdPs
    pub async fn clear_mock_primary_idps(&self) {
        self.mock_primary_idps.write().await.clear();
    }

    /// Remove a specific mock primary IdP by domain
    pub async fn remove_mock_primary_idp(&self, domain: &str) -> bool {
        self.mock_primary_idps
            .write()
            .await
            .remove(domain)
            .is_some()
    }

    /// Get or create the fallback fetcher
    pub async fn fallback_fetcher(&self) -> Result<Arc<FallbackFetcher>, String> {
        self.fallback_fetcher
            .get_or_try_init(|| async {
                FallbackFetcher::new(self.domain.clone()).map(Arc::new)
            })
            .await
            .cloned()
    }

    /// Get the fallback fetcher if already initialized (does not create one)
    ///
    /// This is useful for contexts where you want to use DNS discovery if available,
    /// but don't want to trigger the (potentially blocking) initialization.
    pub fn get_fallback_fetcher(&self) -> Option<Arc<FallbackFetcher>> {
        self.fallback_fetcher.get().cloned()
    }

    /// Rate-limit an outbound email of kind `scope` (e.g. "new_account",
    /// "reset", "add_email") to one per [`EMAIL_SEND_COOLDOWN_SECS`] per address.
    /// Keyed per-scope so a legitimate cross-kind sequence (sign up, then reset)
    /// isn't blocked, while resends of the *same* kind are. On success records
    /// the send; returns `Err(seconds_remaining)` if the caller must wait.
    /// Enforced server-side so it can't be bypassed by reloading the page.
    pub async fn throttle_email(&self, email: &str, scope: &str) -> Result<(), i64> {
        let key = format!("{scope}\u{0}{}", email.to_lowercase());
        let now = chrono::Utc::now();
        let mut times = self.email_send_times.write().await;
        if let Some(last) = times.get(&key) {
            let elapsed = (now - *last).num_seconds();
            if elapsed < EMAIL_SEND_COOLDOWN_SECS {
                return Err(EMAIL_SEND_COOLDOWN_SECS - elapsed);
            }
        }
        times.insert(key, now);
        times.retain(|_, t| (now - *t).num_seconds() < EMAIL_SEND_COOLDOWN_SECS); // bound memory
        Ok(())
    }

    /// Forget all send-throttle entries for an address (any scope) — e.g. on
    /// account cancellation, so a legitimate re-registration isn't blocked.
    pub async fn clear_email_throttle(&self, email: &str) {
        let suffix = format!("\u{0}{}", email.to_lowercase());
        self.email_send_times
            .write()
            .await
            .retain(|k, _| !k.ends_with(&suffix));
    }
}

/// Type alias for the default in-memory state
pub type InMemoryAppState = AppState<
    crate::store::InMemoryUserStore,
    crate::store::InMemorySessionStore,
    crate::email::ConsoleEmailSender,
>;

#[cfg(test)]
mod throttle_tests {
    use super::*;
    use crate::email::ConsoleEmailSender;
    use crate::store::{InMemorySessionStore, InMemoryUserStore};
    use browserid_core::KeyPair;

    fn state() -> InMemoryAppState {
        AppState::new(
            KeyPair::generate(),
            "localhost".into(),
            InMemoryUserStore::new(),
            InMemorySessionStore::new(),
            ConsoleEmailSender::new(),
        )
    }

    #[tokio::test]
    async fn throttle_blocks_second_send_per_address() {
        let s = state();
        assert!(s.throttle_email("a@b.com", "reset").await.is_ok()); // first is allowed
        let blocked = s.throttle_email("A@B.com", "reset").await; // same address+scope (case-insensitive)
        assert!(matches!(blocked, Err(secs) if secs > 0 && secs <= EMAIL_SEND_COOLDOWN_SECS));
        assert!(s.throttle_email("other@b.com", "reset").await.is_ok()); // a different address is independent
        assert!(s.throttle_email("a@b.com", "new_account").await.is_ok()); // different scope, same address: independent
        s.clear_email_throttle("a@b.com").await; // clearing (e.g. cancel) re-opens every scope
        assert!(s.throttle_email("a@b.com", "reset").await.is_ok());
    }
}
