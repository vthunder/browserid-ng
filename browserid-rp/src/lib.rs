//! Relying-party library for BrowserID-NG (device-cert model).
//!
//! The one opt-in an API RP makes to accept browserid identities (human or
//! agent): verify an **access presentation** once at a token-exchange
//! endpoint, mint its **own** bearer token, and keep every other piece of its
//! session machinery unchanged. The RP learns a verified email, the opaque
//! `holder` that acted, and the scopes the warrant grants here. Warrant
//! enforcement is unconditional and fail-closed — a presentation without a
//! warrant for this audience never parses/verifies.
//!
//! Three pieces, composable with any HTTP framework:
//!
//! - [`Verifier`] — checks an `access_cert~assertion~warrant~config_cert`
//!   presentation against the RP's audience, or a managed agent's seven
//!   objects (one `agent_record~config_cert~registration` link before the
//!   warrant; [`VerifiedIdentity::manager`] is then set). Production RPs call
//!   [`Verifier::verify_dnssec`] (keys DNSSEC-resolved, status lists fetched
//!   through the hosted verifier's guarded path). The pinned-key
//!   [`Verifier::verify`] + [`StatusCache`] path is **deprecated** (audit
//!   2026-11 D15) and kept for offline tests only.
//! - [`TokenStore`] — a minimal in-memory bearer-token issuer/authenticator
//!   for RPs that don't already have one. RPs with existing token machinery
//!   use [`Verifier`] + their own store.
//! - [`exchange`] — the token-endpoint core: grant-type check → verify →
//!   issue, returning OAuth-shaped success/error bodies.
//!
//! Discovery helpers: [`Verifier::challenge`] renders the 401
//! `WWW-Authenticate: BrowserID …` header; [`oauth_metadata`] renders the
//! RFC 8414 `.well-known/oauth-authorization-server` document.
//!
//! ```no_run
//! # async fn demo() -> Result<(), browserid_rp::RpError> {
//! use browserid_rp::{Verifier, TokenStore};
//!
//! let verifier = Verifier::new("https://api.example.com")
//!     .accept_fallback("browserid.me"); // key DNSSEC-resolved at verify time
//! // let fetcher = browserid_dnssec::DnsFetcher::new().unwrap();
//! // let id = verifier.verify_dnssec(&presentation, &fetcher).await?;
//! let tokens = TokenStore::new(chrono::Duration::hours(1));
//!
//! // In the /token handler:
//! // let response = browserid_rp::exchange(&verifier, &tokens, &token_request)?;
//! // In protected handlers:
//! // let email = tokens.authenticate(bearer_token);
//! # Ok(()) }
//! ```

mod kept;

use std::collections::HashMap;
use std::sync::RwLock;

use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use rand::RngCore;

use browserid_core::chain::VerifiedChain;
use browserid_core::device::Holder;
use browserid_core::rp_auth::{TokenErrorResponse, GRANT_TYPE_ASSERTION};
use browserid_core::{PublicKey, RpChallenge, ScopeEntry, StatusListToken, StatusRef, TokenRequest, TokenResponse};

pub use browserid_core::rp_auth;

/// Bearer-token prefix issued by [`TokenStore`]
const TOKEN_PREFIX: &str = "bidt_";

#[derive(Debug, thiserror::Error)]
pub enum RpError {
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("well-known document invalid: {0}")]
    WellKnown(String),
}

/// Why a token exchange was refused. Maps onto OAuth error codes via
/// [`ExchangeError::oauth_error`].
#[derive(Debug, thiserror::Error)]
pub enum ExchangeError {
    #[error("unsupported grant_type: {0}")]
    UnsupportedGrantType(String),

    #[error("assertion rejected: {0}")]
    InvalidAssertion(String),
}

impl ExchangeError {
    /// The OAuth `error` code (RFC 6749 §5.2) for this failure
    pub fn oauth_error(&self) -> &'static str {
        match self {
            ExchangeError::UnsupportedGrantType(_) => "unsupported_grant_type",
            ExchangeError::InvalidAssertion(_) => "invalid_grant",
        }
    }

    /// Whether something could not be looked up, rather than being found
    /// false: the same presentation may pass a little later (answer 503, not
    /// 401). The verifier gives its reasons as text; one that is not known
    /// here counts as found false.
    pub fn may_pass_later(&self) -> bool {
        const LOOKUPS: [&str; 5] = [
            "discovery failed: ",
            "status unavailable (fail-closed): ",
            "did not resolve: ",
            "status issuer discovery '",
            "(cached failure)",
        ];
        matches!(self, ExchangeError::InvalidAssertion(e) if LOOKUPS.iter().any(|l| e.contains(l)))
    }

    /// An OAuth-shaped error body (serve with HTTP 400)
    pub fn to_response(&self) -> TokenErrorResponse {
        TokenErrorResponse {
            error: self.oauth_error().to_string(),
            error_description: Some(self.to_string()),
        }
    }
}

/// A verified presentation: what the RP learns
#[derive(Debug, Clone)]
pub struct VerifiedIdentity {
    /// The **grantor** — the identity the action attributes to
    pub email: String,
    /// The IdP that issued the grantor's config cert
    pub issuer: String,
    /// The **grantee** — the identity that acted (== `email` for plain
    /// logins; a distinct agent/service identity for delegated grants)
    pub grantee: String,
    /// The IdP that issued the grantee's access cert
    pub grantee_issuer: String,
    /// The opaque broker-assigned holder that acted (which of the user's
    /// things); advisory — authorization keys off email + scopes, not this.
    pub holder: Holder,
    /// The warrant's scopes projected to their identity strings (§5);
    /// [`exchange`] applies the RP scope policy (intersection) when issuing
    /// a token. Parameters (a `cap` on `pay:`, `mode` on `sign:`, …) are in
    /// [`scope_entries`](Self::scope_entries).
    pub scopes: Vec<String>,
    /// The warrant's scope entries, **verbatim** (spec §5; audit 2026-11 D7):
    /// a parameterized entry keeps its parameters so the RP — the audience
    /// that enforces them — sees every attenuation the grantor wrote.
    pub scope_entries: Vec<ScopeEntry>,
    /// The warrant's revocation ref, for RPs that re-check long-lived
    /// sessions out of band (the verify itself already checked it)
    pub warrant_status: Option<StatusRef>,
    /// The acting identity (spec §6.1 step 9). Always equal to `grantee`;
    /// with [`manager`](Self::manager) set, a managed agent.
    pub actor: String,
    /// Managed agents: the manager that passed the grantor's grant on to
    /// `actor`. `None` for a four-object presentation. When set, `email` is
    /// still the owner, and `scopes` / `scope_entries` are the agent
    /// record's (never wider than the manager's grant).
    pub manager: Option<String>,
    /// Every revocation ref the verify checked. An RP that re-checks a
    /// long-lived session re-checks all of these: for a managed agent,
    /// `warrant_status` alone misses the agent's own bit (the registration's)
    /// and the manager's config cert.
    pub status_refs: Vec<StatusRef>,
}

/// The longest [`Verifier::keep_issuers`] keeps anything: as long as a
/// revocation list is.
pub const KEEP_ISSUERS_MAX: std::time::Duration = std::time::Duration::from_secs(300);

/// How long [`Verifier::verify_dnssec`] may take, all lookups together.
const VERIFY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Presentation verifier for one RP audience, trusting an explicit set of
/// issuer keys. Trust is per-domain: the core join already enforces that the
/// access cert and config cert share one issuer, and the RP's issuer-key
/// table decides which issuers it accepts (a primary for its own domain, or
/// an accepted fallback such as browserid.me).
pub struct Verifier {
    audience: String,
    issuer_keys: HashMap<String, PublicKey>,
    /// Trusted issuers that are **primaries**: authoritative for exactly
    /// their own domain's identities, never anyone else's (spec §8
    /// conformance). Issuers in `issuer_keys` but not here are accepted
    /// **fallbacks**: they may vouch for identities at domains that have no
    /// declared primary.
    primaries: std::collections::HashSet<String>,
    /// Accepted **fallback** issuer domains (spec §8.1) — the brokers this RP
    /// will honor for a no-primary email. Keys are DNSSEC-resolved at verify
    /// time (a fallback broker publishes its own `_browserid` record), so this
    /// is policy only, never a pinned key.
    accepted_fallbacks: std::collections::HashSet<String>,
    /// The RP's own scope vocabulary — advertised in the challenge, and the
    /// upper bound on what an agent token is granted
    scopes: Vec<String>,
    /// Revocation status cache (core §6.4); when set, presented credentials
    /// carrying `status` claims are checked against it
    status_cache: Option<std::sync::Arc<StatusCache>>,
    /// Spec §6.4 makes the three status checks mandatory and fail-closed, so
    /// by default a presentation carrying a `status` ref is rejected unless a
    /// [`StatusCache`] is configured to check it. `without_status_checks()`
    /// opts out (dev/test only — non-conformant, pinned-table path only:
    /// [`Verifier::verify_dnssec`] always checks fail-closed).
    require_status_checks: bool,
    /// Cache of verified foreign status-list tokens for the
    /// [`Verifier::verify_dnssec`] path (same machinery as the hosted
    /// verifier's, bean kozn).
    foreign_status_lists: browserid_verifier::StatusLists,
    /// How long [`Verifier::verify_dnssec`] uses what it found about an
    /// issuer again, and what it found ([`Verifier::keep_issuers`]).
    issuers: Option<kept::Issuers>,
    /// Relax the SSRF guard on foreign status fetches to permit `http` and
    /// private/loopback hosts. MUST stay `false` in production; see
    /// [`Verifier::allow_private_status_hosts`].
    allow_private_status_hosts: bool,
}

impl Verifier {
    /// `audience` is what assertions/warrants must be signed for — usually
    /// the API origin, and the same string advertised in the challenge
    pub fn new(audience: impl Into<String>) -> Self {
        Self {
            audience: audience.into(),
            issuer_keys: HashMap::new(),
            primaries: std::collections::HashSet::new(),
            accepted_fallbacks: std::collections::HashSet::new(),
            scopes: Vec::new(),
            status_cache: None,
            require_status_checks: true,
            foreign_status_lists: browserid_verifier::StatusLists::new(),
            issuers: None,
            allow_private_status_hosts: false,
        }
    }

    /// Relax the SSRF guard on [`Verifier::verify_dnssec`]'s foreign status
    /// fetches to permit `http` and private/loopback hosts. Dev/test only —
    /// local status authorities run on `127.0.0.1`; MUST NOT be set in
    /// production.
    pub fn allow_private_status_hosts(mut self) -> Self {
        self.allow_private_status_hosts = true;
        self
    }

    /// Use what [`Verifier::verify_dnssec`] found about an issuer (its keys
    /// and host, or that a domain has none) again for `time`, instead of
    /// looking it up several times for every presentation. Off by default.
    ///
    /// At most [`KEEP_ISSUERS_MAX`], as for status lists, and never past the
    /// validity of the proof it came from. A presentation that does not
    /// verify against something kept is checked once more against fresh
    /// lookups, so an issuer's new keys work at once. That is done for each
    /// issuer at most twice a minute, and if the lookup fails, what is kept
    /// stays. Keys an issuer withdrew work until `time` is up.
    ///
    /// With this on, a failed lookup is remembered for some seconds, and
    /// issuers never seen before get a limited number of lookups: beyond it
    /// they are refused as "discovery failed", and may try again.
    pub fn keep_issuers(mut self, time: std::time::Duration) -> Self {
        self.issuers = Some(kept::Issuers::new(time.min(KEEP_ISSUERS_MAX)));
        self
    }

    /// Accept presentations whose credentials carry `status` refs even when no
    /// [`StatusCache`] is configured to check them. **Non-conformant** (spec
    /// §6.4 requires the three checks, fail-closed) — dev/test only.
    pub fn without_status_checks(mut self) -> Self {
        self.require_status_checks = false;
        self
    }

    /// Check presented credentials against a revocation status cache
    /// (core §6.4) on the pinned-table [`Verifier::verify`] path. Refresh the
    /// cache out of band ([`Verifier::refresh_status`] or
    /// [`StatusCache::refresh`]); verification itself stays synchronous.
    /// Without a cache, a presentation carrying a `status` ref is rejected
    /// fail-closed (unless `without_status_checks()` opted out).
    ///
    /// **Deprecated** (audit 2026-11 D15, Q3): production RPs use
    /// [`Verifier::verify_dnssec`], whose status fetches run the hosted
    /// verifier's guarded path. Removed at the next major.
    pub fn with_status_cache(mut self, cache: std::sync::Arc<StatusCache>) -> Self {
        self.status_cache = Some(cache);
        self
    }

    /// Declare the RP's scope vocabulary (spec §7.2). Advertised in the
    /// challenge; agent tokens are bounded by the intersection of these with
    /// the warrant's scopes.
    pub fn with_scopes(mut self, scopes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// The RP's declared scope vocabulary
    pub fn scopes(&self) -> &[String] {
        &self.scopes
    }

    /// Accept `domain` as a **fallback** broker (spec §8.1): it may vouch for
    /// identities at any domain that is not itself a DNSSEC primary. Policy
    /// only — the key is DNSSEC-resolved at verify time
    /// ([`Verifier::verify_dnssec`]).
    pub fn accept_fallback(mut self, domain: impl Into<String>) -> Self {
        self.accepted_fallbacks.insert(domain.into());
        self
    }

    /// **Offline/testing only** — pin `domain` as an accepted **fallback**
    /// issuer signed by `key`, for the synchronous [`Verifier::verify`] path
    /// (no network). Production uses [`Verifier::verify_dnssec`], which resolves
    /// keys from the DNSSEC `_browserid` record — the sole root of trust — and
    /// never from a pinned or `.well-known`-served key.
    pub fn trust_issuer(mut self, domain: impl Into<String>, key: PublicKey) -> Self {
        let domain = domain.into();
        self.accepted_fallbacks.insert(domain.clone());
        self.issuer_keys.insert(domain, key);
        self
    }

    /// **Offline/testing only** — pin `domain` as a **primary** IdP signed by
    /// `key`, for the synchronous [`Verifier::verify`] path. Authoritative for
    /// exactly `*@domain`. Production uses [`Verifier::verify_dnssec`].
    pub fn trust_primary(mut self, domain: impl Into<String>, key: PublicKey) -> Self {
        let domain = domain.into();
        self.primaries.insert(domain.clone());
        self.issuer_keys.insert(domain, key);
        self
    }

    /// Is `iss` authoritative for `identity` under this RP's trust policy?
    /// A primary vouches only for its own domain; a domain with a declared
    /// primary accepts nothing else; otherwise any trusted fallback vouches.
    fn issuer_conformant(&self, identity: &str, iss: &str) -> bool {
        let Some(domain) = browserid_core::identity::email_domain(identity) else {
            return false;
        };
        if self.primaries.contains(domain) || self.primaries.contains(iss) {
            return iss == domain;
        }
        self.issuer_keys.contains_key(iss)
    }

    /// The audience this verifier (and its challenge) is bound to
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// Fetch a status list from `uri`, verify it against this RP's trusted
    /// issuer table (the list's `iss` claim must be a trusted issuer AND the
    /// URI's host, §6.3), and cache it. Call at startup and on a refresh
    /// timer (reference: the list's `ttl`, 5 min) — [`Verifier::verify`]
    /// stays synchronous and rejects fail-closed while a needed list is
    /// missing or stale.
    ///
    /// The fetch follows the safe-fetch rules of §7.5 (no redirects, `https`
    /// to a public address only, bounded size and time).
    #[deprecated(
        since = "0.1.0",
        note = "pinned-table status path (audit 2026-11 D15): use Verifier::verify_dnssec, whose status fetches run the hosted verifier's guarded path"
    )]
    pub async fn refresh_status(&self, uri: &str) -> Result<(), RpError> {
        let cache = self.status_cache.as_ref().ok_or_else(|| {
            RpError::WellKnown("no status cache configured (Verifier::with_status_cache)".into())
        })?;
        let token = fetch_status_list(uri, self.allow_private_status_hosts).await?;
        let key = self.issuer_keys.get(&token.claims().iss).ok_or_else(|| {
            RpError::WellKnown(format!(
                "status list at {uri} is signed by '{}', not a trusted issuer",
                token.claims().iss
            ))
        })?;
        token
            .verify(key, uri)
            .map_err(|e| RpError::WellKnown(format!("status list: {e}")))?;
        cache.insert(uri, token);
        Ok(())
    }

    /// Verify an access presentation
    /// (`access_cert~assertion~warrant~config_cert`): audience, expiry, the
    /// full cryptographic join (assertion ← access cert; warrant ← config
    /// cert; both certs ← one trusted issuer; identity/subject/audience
    /// consistent), issuer trust, and — when a status cache is configured —
    /// the three revocation refs (access cert, config cert, warrant).
    ///
    /// **Offline/testing only** — the pinned-key path. Production RPs use
    /// [`Verifier::verify_dnssec`] (audit 2026-11 D15: the pinned path's
    /// status machinery is deprecated and removed at the next major).
    pub fn verify(&self, presentation: &str) -> Result<VerifiedIdentity, ExchangeError> {
        let pres = browserid_verifier::parse_presentation(presentation)
            .map_err(|e| ExchangeError::InvalidAssertion(e.strip_prefix("parse: ").unwrap_or(&e).to_string()))?;

        let trusted_key = |domain: &str| {
            self.issuer_keys
                .get(domain)
                .cloned()
                .ok_or_else(|| browserid_core::Error::DiscoveryFailed {
                    domain: domain.to_string(),
                    reason: "issuer not trusted by this RP".to_string(),
                })
        };
        // A managed agent's registration is signed by the registry named by
        // its `status.uri` host (core has checked that `registry` is that
        // host): on this path, the pinned key for that host, the one
        // [`Verifier::refresh_status`] verifies its status list under.
        let verified = pres
            .verify(&self.audience, trusted_key, |registry, _status_uri| trusted_key(registry))
            .map_err(|e| ExchangeError::InvalidAssertion(e.to_string()))?;

        self.finish_verify(verified, |identity, iss| self.issuer_conformant(identity, iss))
    }

    /// Verify a presentation the **conformant** way (spec §3), by running the
    /// SAME algorithm the hosted `/verify` endpoint runs
    /// ([`browserid_verifier::verify_access_core`], bean kozn): every issuer's
    /// key resolves from its authenticated `_browserid` DNSSEC record — the
    /// sole root of trust — honoring a hosted primary's `host=`; an identity's
    /// own domain is authoritative iff it is a DNSSEC primary, otherwise an
    /// accepted fallback ([`Verifier::accept_fallback`]) may vouch for it; and
    /// the three revocation refs are checked **fail-closed** (core §6.4) by
    /// authenticated, SSRF-guarded fetch of their foreign status lists. There
    /// is no opt-out on this path — `without_status_checks()` applies only to
    /// the pinned-table [`Verifier::verify`], the offline/test convenience.
    pub async fn verify_dnssec(
        &self,
        presentation: &str,
        fetcher: &browserid_dnssec::DnsFetcher,
    ) -> Result<VerifiedIdentity, ExchangeError> {
        let discoverer = self.discoverer(fetcher);
        let accepted: Vec<String> = self.accepted_fallbacks.iter().cloned().collect();

        // An RP has no own status list: every ref is foreign. `own_uri` is
        // empty (no ref matches), so the own-list hook is unreachable.
        let no_own_list = |_: u64| Err("RP has no own status list".to_string());
        let status = browserid_verifier::StatusCtx {
            own_uri: String::new(),
            is_own_revoked: &no_own_list,
            cache: &self.foreign_status_lists,
            allow_private_hosts: self.allow_private_status_hosts,
        };

        // Each lookup has its own limit; together they get this.
        tokio::time::timeout(VERIFY_TIMEOUT, self.verify_with_discoverer(presentation, &discoverer, &accepted, status))
            .await
            .unwrap_or_else(|_| Err(ExchangeError::InvalidAssertion("discovery failed: it took too long".into())))
    }

    fn discoverer(&self, fetcher: &browserid_dnssec::DnsFetcher) -> browserid_verifier::FallbackFetcher {
        // The trusted broker is only the discovery target for no-primary
        // domains; whether an issuer is ACCEPTED is decided by
        // `accepted_fallbacks` (an empty set rejects every no-primary
        // identity, the strictest posture).
        let trusted_broker = self.accepted_fallbacks.iter().min().cloned().unwrap_or_else(|| "browserid.me".to_string());
        browserid_verifier::FallbackFetcher::with_dns_fetcher(fetcher.clone(), trusted_broker)
    }

    /// Whether each of `refs` (a [`VerifiedIdentity`]'s, say) is revoked, by
    /// lists read now; `None` where that cannot be told. Issuers are kept as
    /// for [`Self::verify_dnssec`].
    pub async fn revoked_now(&self, refs: &[StatusRef], fetcher: &browserid_dnssec::DnsFetcher) -> Vec<Option<bool>> {
        self.revoked_by(refs, &self.discoverer(fetcher)).await
    }

    async fn revoked_by(&self, refs: &[StatusRef], discoverer: &impl browserid_verifier::Discoverer) -> Vec<Option<bool>> {
        let accepted: Vec<String> = self.accepted_fallbacks.iter().cloned().collect();
        // Each list once, and none from before.
        let lists = browserid_verifier::StatusLists::new();
        let mut out = Vec::with_capacity(refs.len());
        for r in refs {
            let private = self.allow_private_status_hosts;
            let told = match &self.issuers {
                None => browserid_verifier::check_foreign_status(r, discoverer, &lists, private).await,
                Some(issuers) => {
                    let kept = issuers.over(discoverer, &accepted);
                    let mut told = browserid_verifier::check_foreign_status(r, &kept, &lists, private).await;
                    while told.is_err() && kept.look_again() {
                        told = browserid_verifier::check_foreign_status(r, &kept, &lists, private).await;
                    }
                    told
                }
            };
            if let Err(e) = &told {
                tracing::warn!("a revocation list could not be read: {e}");
            }
            out.push(told.ok());
        }
        out
    }

    /// [`Verifier::verify_dnssec`] over any discoverer: the hosted verifier's
    /// algorithm, with this RP's audience.
    async fn verify_with_discoverer(
        &self,
        presentation: &str,
        discoverer: &impl browserid_verifier::Discoverer,
        accepted: &[String],
        status: browserid_verifier::StatusCtx<'_>,
    ) -> Result<VerifiedIdentity, ExchangeError> {
        let own_uri = status.own_uri.clone();
        let (is_own_revoked, cache, allow_private_hosts) = (status.is_own_revoked, status.cache, status.allow_private_hosts);
        let again = || browserid_verifier::StatusCtx { own_uri: own_uri.clone(), is_own_revoked, cache, allow_private_hosts };
        let verified = match &self.issuers {
            None => browserid_verifier::verify_chain_core(presentation, &self.audience, discoverer, accepted, status).await,
            Some(issuers) => {
                let kept = issuers.over(discoverer, accepted);
                let mut verified = browserid_verifier::verify_chain_core(presentation, &self.audience, &kept, accepted, status).await;
                // It may be what was kept that is out of date. Checking stops
                // at the first issuer that does not fit, so this may take one
                // round for each; no issuer gets two.
                while verified.is_err() && kept.look_again() {
                    verified = browserid_verifier::verify_chain_core(presentation, &self.audience, &kept, accepted, again()).await;
                }
                verified
            }
        };
        Ok(identity_of(verified.map_err(ExchangeError::InvalidAssertion)?))
    }

    /// Shared post-join checks (status + issuer conformance) and result
    /// assembly, parameterized by how issuer authority is decided (pinned
    /// policy for [`verify`], DNSSEC for [`verify_dnssec`]).
    fn finish_verify(
        &self,
        chain: VerifiedChain,
        is_conformant: impl Fn(&str, &str) -> bool,
    ) -> Result<VerifiedIdentity, ExchangeError> {
        // Revocation status (core §6.4): the three checks are mandatory and
        // fail-closed. Revoked → reject; unknown/stale → reject unless the
        // cache was explicitly built `fail_open()`; refs present with no
        // cache at all → reject unless `without_status_checks()` opted out.
        // With a link there are five refs, not three (the manager's config
        // cert and the registration).
        let refs: Vec<StatusRef> = browserid_verifier::ordered_status_checks(&chain)
            .into_iter()
            .filter_map(|(_, r)| r)
            .collect();
        match &self.status_cache {
            Some(cache) => {
                for r in &refs {
                    match cache.check(r) {
                        StatusVerdict::Revoked => {
                            return Err(ExchangeError::InvalidAssertion(
                                "credential revoked (status list)".into(),
                            ));
                        }
                        StatusVerdict::Valid => {}
                        StatusVerdict::Unknown if cache.is_fail_closed() => {
                            return Err(ExchangeError::InvalidAssertion(
                                "credential status unavailable (fail-closed policy)".into(),
                            ));
                        }
                        StatusVerdict::Unknown => {}
                    }
                }
            }
            None if self.require_status_checks && !refs.is_empty() => {
                return Err(ExchangeError::InvalidAssertion(
                    "credential carries a status ref but this RP has no status cache \
                     configured (fail-closed; see Verifier::with_status_cache)"
                        .into(),
                ));
            }
            None => {}
        }

        // Issuer conformance (spec §6.2/§8): each identity's issuer must be
        // authoritative for THAT identity — the grantor's config-cert issuer,
        // the grantee's access-cert issuer and, with a link, the manager's
        // config-cert issuer, independently. Without this, any trusted key
        // could vouch for any identity.
        let verified = &chain.access;
        let mut pairs = vec![
            (&verified.email, &verified.issuer),
            (&verified.grantee, &verified.grantee_issuer),
        ];
        pairs.extend(chain.links.iter().map(|l| (&l.manager, &l.manager_issuer)));
        for (identity, iss) in pairs {
            if !is_conformant(identity, iss) {
                return Err(ExchangeError::InvalidAssertion(format!(
                    "issuer '{iss}' is not authoritative for '{identity}'"
                )));
            }
        }

        Ok(identity_of(chain))
    }

    /// The 401 `WWW-Authenticate` challenge advertising this RP's auth API
    /// (including its scope vocabulary, if declared)
    pub fn challenge(&self, token_endpoint: impl Into<String>) -> RpChallenge {
        let challenge = RpChallenge::new(self.audience.clone(), token_endpoint);
        if self.scopes.is_empty() {
            challenge
        } else {
            challenge.with_scopes(self.scopes.iter().cloned())
        }
    }
}

struct TokenRecord {
    email: String,
    /// The opaque holder that acted; `None` for a bare [`TokenStore::issue`].
    holder: Option<String>,
    /// Granted scopes (post-intersection); `None` for plain login tokens
    scopes: Option<Vec<String>>,
    expires_at: DateTime<Utc>,
}

/// What a bearer token resolves to
#[derive(Debug, Clone)]
pub struct TokenGrant {
    pub email: String,
    /// The opaque holder that acted; `None` for a bare [`TokenStore::issue`].
    pub holder: Option<String>,
    /// Granted scopes; `None` for plain login tokens
    pub scopes: Option<Vec<String>>,
}

/// Minimal in-memory bearer-token store: `issue` at the token endpoint,
/// `authenticate` in protected handlers. Reference implementation — an RP
/// with existing session/token machinery should keep using its own.
pub struct TokenStore {
    tokens: RwLock<HashMap<String, TokenRecord>>,
    ttl: Duration,
}

impl TokenStore {
    pub fn new(ttl: Duration) -> Self {
        Self {
            tokens: RwLock::new(HashMap::new()),
            ttl,
        }
    }

    /// Mint a bearer token for a verified email (plain login, no holder/scopes)
    pub fn issue(&self, email: &str) -> TokenResponse {
        self.issue_with(email, None, None)
    }

    /// Mint a bearer token recording the acting holder + granted scopes.
    /// The token is bounded server-side by `scopes` — resolve them via
    /// [`TokenStore::grant`] in protected handlers.
    pub fn issue_with(
        &self,
        email: &str,
        holder: Option<Holder>,
        scopes: Option<Vec<String>>,
    ) -> TokenResponse {
        let holder = holder.map(|h| h.as_str().to_string());
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        let token = format!(
            "{}{}",
            TOKEN_PREFIX,
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
        );
        self.tokens.write().unwrap().insert(
            token.clone(),
            TokenRecord {
                email: email.to_string(),
                holder: holder.clone(),
                scopes: scopes.clone(),
                expires_at: Utc::now() + self.ttl,
            },
        );
        TokenResponse {
            access_token: token,
            token_type: "Bearer".to_string(),
            expires_in: self.ttl.num_seconds(),
            email: Some(email.to_string()),
            holder,
            scopes,
        }
    }

    /// Resolve a bearer token to its email; `None` if unknown or expired
    pub fn authenticate(&self, token: &str) -> Option<String> {
        self.grant(token).map(|g| g.email)
    }

    /// Resolve a bearer token to its full grant (email + holder + granted
    /// scopes); `None` if unknown or expired
    pub fn grant(&self, token: &str) -> Option<TokenGrant> {
        let tokens = self.tokens.read().unwrap();
        let record = tokens.get(token)?;
        if record.expires_at < Utc::now() {
            return None;
        }
        Some(TokenGrant {
            email: record.email.clone(),
            holder: record.holder.clone(),
            scopes: record.scopes.clone(),
        })
    }

    /// Revoke a token immediately
    pub fn revoke(&self, token: &str) {
        self.tokens.write().unwrap().remove(token);
    }

    /// Drop expired tokens (call opportunistically)
    pub fn cleanup(&self) {
        let now = Utc::now();
        self.tokens
            .write()
            .unwrap()
            .retain(|_, r| r.expires_at >= now);
    }
}

/// What the RP learns from a verified presentation, four objects or seven.
fn identity_of(chain: VerifiedChain) -> VerifiedIdentity {
    let status_refs = browserid_verifier::ordered_status_checks(&chain)
        .into_iter()
        .filter_map(|(_, r)| r)
        .collect();
    let manager = chain.manager().map(str::to_string);
    let v = chain.access;
    VerifiedIdentity {
        email: v.email,
        issuer: v.issuer,
        actor: v.grantee.clone(),
        grantee: v.grantee,
        grantee_issuer: v.grantee_issuer,
        holder: v.holder,
        scopes: v.scopes,
        scope_entries: v.scope_entries,
        warrant_status: v.warrant_status,
        manager,
        status_refs,
    }
}

/// The token-endpoint core: check the grant type, verify the presentation,
/// issue a token. Wire it to POST `/token` in any framework; on `Err`, serve
/// `err.to_response()` with HTTP 400.
///
/// Scope policy (spec §7.3): the user/agent axis is gone — a token is scoped
/// by the warrant it presents. A warrant carrying only the `login` sentinel
/// (or no scopes) is a plain login and carries **no** scope bound (`None`);
/// otherwise the token is bounded by the intersection of the warrant's
/// (non-`login`) scopes with the RP's declared vocabulary.
pub fn exchange(
    verifier: &Verifier,
    tokens: &TokenStore,
    request: &TokenRequest,
) -> Result<TokenResponse, ExchangeError> {
    if request.grant_type != GRANT_TYPE_ASSERTION {
        return Err(ExchangeError::UnsupportedGrantType(
            request.grant_type.clone(),
        ));
    }
    let identity = verifier.verify(&request.assertion)?;
    // The `login` scope is the plain-login sentinel — filter it; what remains
    // are the real grant scopes. No real scopes → an unscoped login token.
    let granted: Vec<String> = identity
        .scopes
        .iter()
        .filter(|s| *s != "login")
        .cloned()
        .collect();
    let scopes = if granted.is_empty() {
        None
    } else {
        Some(grant_scopes(&granted, verifier.scopes()))
    };
    Ok(tokens.issue_with(&identity.email, Some(identity.holder), scopes))
}

/// Intersection of warrant scopes with the RP's declared vocabulary; an
/// unqualified (empty) warrant scope set grants the full declared set.
fn grant_scopes(warrant_scopes: &[String], rp_scopes: &[String]) -> Vec<String> {
    if warrant_scopes.is_empty() {
        rp_scopes.to_vec()
    } else {
        warrant_scopes
            .iter()
            .filter(|s| rp_scopes.contains(s))
            .cloned()
            .collect()
    }
}

/// Fetch an IdP's key from its `/.well-known/browserid`; returns
/// `(domain, key)` where domain is the URL's host (with port, if any).
/// RFC 8414 authorization-server metadata for out-of-band discovery. Serve
/// as JSON at `/.well-known/oauth-authorization-server`. `issuer` is the
/// RP's base URL.
pub fn oauth_metadata(issuer: &str, token_endpoint: &str) -> serde_json::Value {
    serde_json::json!({
        "issuer": issuer,
        "token_endpoint": token_endpoint,
        "grant_types_supported": [GRANT_TYPE_ASSERTION],
        "token_endpoint_auth_methods_supported": ["none"],
        // Required by RFC 8414 even though the assertion grant never uses it
        "response_types_supported": [],
    })
}

/// A status-check verdict (core §6.4)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusVerdict {
    /// The bit is set — the credential is revoked
    Revoked,
    /// A fresh list covers this index and the bit is clear
    Valid,
    /// No list, a stale list, or a signature/URI mismatch — the check could
    /// not be made; policy decides (fail-open degrades to TTL semantics)
    Unknown,
}

/// A cache of issuer-signed status lists (core §6.4) for the pinned-table
/// [`Verifier::verify`] path. Refresh out of band — on a timer, or
/// opportunistically when [`StatusCache::check`] returns `Unknown` — and
/// verification stays synchronous. Callers that need revocation to be
/// visible sooner than the issuer's `ttl` can bound staleness by
/// time-since-fetch with [`StatusCache::check_within`]. A list is honored
/// for at most [`MAX_STATUS_TTL`] past its `iat` whatever `ttl` it declares.
///
/// **Deprecated** (audit 2026-11 D15, Q3): production RPs use
/// [`Verifier::verify_dnssec`], which fetches, verifies and caches status
/// lists through the hosted verifier's guarded path
/// (`browserid_verifier::verify::fetch_foreign_status_list`). This type is
/// kept for offline tests and removed at the next major.
///
/// ```no_run
/// # #[allow(deprecated)]
/// # async fn demo(issuer_key: browserid_core::PublicKey) -> Result<(), browserid_rp::RpError> {
/// let cache = std::sync::Arc::new(browserid_rp::StatusCache::new());
/// cache.refresh("https://browserid.me/.well-known/browserid-status", &issuer_key).await?;
/// // Verifier::new(...).with_status_cache(cache.clone())
/// # Ok(()) }
/// ```
pub struct StatusCache {
    lists: RwLock<HashMap<String, CachedList>>,
    fail_closed: bool,
    /// Extra seconds a list stays usable past its advertised `ttl`
    grace_seconds: i64,
    allow_private_hosts: bool,
}

/// A cached list plus when we obtained it. The token's own `iat`/`ttl` bound
/// how stale the *issuer* says it may be; `fetched` bounds how stale *we* let
/// it get — see [`StatusCache::check_within`].
struct CachedList {
    token: StatusListToken,
    fetched: std::time::Instant,
}

impl Default for StatusCache {
    fn default() -> Self {
        Self::new()
    }
}

impl StatusCache {
    pub fn new() -> Self {
        Self {
            lists: RwLock::new(HashMap::new()),
            // Spec §6.4: an unreachable/stale status authority is "cannot
            // prove unrevoked" → reject. Fail-open is an explicit opt-out.
            fail_closed: true,
            // A short grace beyond the advertised ttl before entries go
            // Unknown (then policy applies) — absorbs refresh jitter.
            grace_seconds: 600,
            allow_private_hosts: false,
        }
    }

    /// Let [`Self::refresh`] and [`Self::refresh_with_keys`] fetch lists
    /// from `http` and from loopback or private addresses. For a local
    /// development broker and for tests; never in production, where a
    /// status URI is attacker-authored.
    pub fn allow_private_hosts(mut self) -> Self {
        self.allow_private_hosts = true;
        self
    }

    /// Treat `Unknown` (missing/stale list) as a rejection — the default.
    pub fn fail_closed(mut self) -> Self {
        self.fail_closed = true;
        self
    }

    /// Treat `Unknown` (missing/stale list) as acceptable, degrading to
    /// TTL-only semantics. **Non-conformant** (spec §6.4) — use only where
    /// availability is worth more than revocation latency.
    pub fn fail_open(mut self) -> Self {
        self.fail_closed = false;
        self
    }

    pub fn is_fail_closed(&self) -> bool {
        self.fail_closed
    }

    /// Fetch `uri` (safe-fetch rules of §7.5: no redirects, `https` to a
    /// public address only, bounded size and time; the list's `iss` must be
    /// the URI's host), verify the token against `issuer_key` (and that it
    /// is for `uri`), and cache it.
    #[deprecated(
        since = "0.1.0",
        note = "pinned-table status path (audit 2026-11 D15): use Verifier::verify_dnssec, whose status fetches run the hosted verifier's guarded path"
    )]
    pub async fn refresh(&self, uri: &str, issuer_key: &PublicKey) -> Result<(), RpError> {
        let token = fetch_status_list(uri, self.allow_private_hosts).await?;
        token
            .verify(issuer_key, uri)
            .map_err(|e| RpError::WellKnown(format!("status list: {e}")))?;
        self.insert(uri, token);
        Ok(())
    }

    /// As [`StatusCache::refresh`], for an issuer with a key set: the list
    /// verifies under the key its `kid` names.
    pub async fn refresh_with_keys(
        &self,
        uri: &str,
        issuer_keys: &browserid_core::IssuerKeys,
    ) -> Result<(), RpError> {
        let token = fetch_status_list(uri, self.allow_private_hosts).await?;
        token
            .verify_issuer(issuer_keys, uri)
            .map_err(|e| RpError::WellKnown(format!("status list: {e}")))?;
        self.insert(uri, token);
        Ok(())
    }

    /// Insert an already-verified token (tests, detached snapshots)
    pub fn insert(&self, uri: &str, token: StatusListToken) {
        self.insert_fetched_ago(uri, token, std::time::Duration::ZERO);
    }

    /// Like [`insert`](Self::insert), but backdates the fetch instant — for
    /// tests that need an aged entry without waiting for one.
    pub fn insert_fetched_ago(
        &self,
        uri: &str,
        token: StatusListToken,
        ago: std::time::Duration,
    ) {
        let fetched = std::time::Instant::now()
            .checked_sub(ago)
            .unwrap_or_else(std::time::Instant::now);
        self.lists
            .write()
            .unwrap()
            .insert(uri.to_string(), CachedList { token, fetched });
    }

    /// How long ago the list at `uri` was fetched, if it is cached at all.
    pub fn age(&self, uri: &str) -> Option<std::time::Duration> {
        self.lists.read().unwrap().get(uri).map(|c| c.fetched.elapsed())
    }

    pub fn check(&self, r: &StatusRef) -> StatusVerdict {
        self.verdict(r, None)
    }

    /// [`check`](Self::check), but additionally treats a copy we fetched more
    /// than `max_age` ago as `Unknown` — even while the issuer's own `ttl`
    /// (plus grace) says it is still usable. Callers that refresh on `Unknown`
    /// thereby bound revocation latency to `max_age`; if that refresh fails,
    /// falling back to plain `check` keeps the still-in-ttl copy usable, so
    /// availability degrades to §6.4 TTL semantics rather than hard-failing.
    pub fn check_within(&self, r: &StatusRef, max_age: std::time::Duration) -> StatusVerdict {
        self.verdict(r, Some(max_age))
    }

    fn verdict(&self, r: &StatusRef, max_age: Option<std::time::Duration>) -> StatusVerdict {
        let lists = self.lists.read().unwrap();
        match lists.get(&r.uri) {
            // The issuer-declared `ttl` is capped (audit M3 / 2026-11 D15): a
            // ten-year `ttl` must not pin an all-clear list past a revocation.
            Some(c)
                if c.token.is_fresh_capped(self.grace_seconds, MAX_STATUS_TTL)
                    && max_age.is_none_or(|m| c.fetched.elapsed() <= m) =>
            {
                match c.token.revoked(r.idx) {
                    Some(true) => StatusVerdict::Revoked,
                    Some(false) => StatusVerdict::Valid,
                    // The list does not reach that far.
                    None => StatusVerdict::Unknown,
                }
            }
            _ => StatusVerdict::Unknown,
        }
    }
}

/// Ceiling on how long a cached status list is honored past its `iat`,
/// regardless of the `ttl` its issuer declares — the hosted verifier's
/// 5-minute reference window (audit M3; 2026-11 D15 for this path).
pub const MAX_STATUS_TTL: i64 = 300;

/// Max bytes read from a status list (a zlib-compressed bitstring; the
/// decompressor is separately capped in core).
const MAX_STATUS_BODY: usize = 4 * 1024 * 1024;

/// The pinned-table path's status fetch, made safe by construction (audit
/// 2026-11 D15; July H1 class): the URI is attacker-reachable only via an
/// operator's configuration here, but the same §7.5 rules apply as on the
/// hosted path — `https` only, no redirects, no private/loopback/link-local
/// address (`browserid_verifier::fetch::check_status_url`), bounded body
/// and time — and the list's `iss` must be the URI's host (§6.3).
async fn fetch_status_list(uri: &str, allow_private: bool) -> Result<StatusListToken, RpError> {
    let failed = |e: String| RpError::WellKnown(format!("status list at {uri}: {e}"));
    browserid_verifier::fetch::check_status_url(uri, allow_private).map_err(failed)?;
    let body = browserid_verifier::fetch::fetch_text(uri, MAX_STATUS_BODY, allow_private).await.map_err(failed)?;
    let token = StatusListToken::parse(body.trim())
        .map_err(|e| RpError::WellKnown(format!("status list: {e}")))?;
    let host = reqwest::Url::parse(uri)
        .ok()
        .and_then(|u| {
            u.host_str().map(|h| match u.port() {
                Some(p) => format!("{h}:{p}"),
                None => h.to_string(),
            })
        })
        .unwrap_or_default();
    if token.claims().iss != host {
        return Err(RpError::WellKnown(format!(
            "status list at {uri} is signed by '{}', not the list host '{host}'",
            token.claims().iss
        )));
    }
    Ok(token)
}

/// RFC 8414 metadata including the RP's scope vocabulary
pub fn oauth_metadata_with_scopes(
    issuer: &str,
    token_endpoint: &str,
    scopes: &[String],
) -> serde_json::Value {
    let mut metadata = oauth_metadata(issuer, token_endpoint);
    metadata["scopes_supported"] = serde_json::json!(scopes);
    metadata
}

#[cfg(test)]
mod tests {
    use super::*;
    use browserid_core::device::{AccessCert, DeviceCert, HolderMatcher, Purpose, Warrant};
    use browserid_core::{Assertion, KeyPair};

    const AUDIENCE: &str = "https://api.example.com";
    const ISSUER: &str = "browserid.example";

    /// Build a full device-model presentation for `email` at `audience`,
    /// with the warrant issued for `warrant_audience` and `warrant_scopes`.
    fn presentation(
        issuer_kp: &KeyPair,
        email: &str,
        holder: &str,
        audience: &str,
        warrant_audience: &str,
        warrant_scopes: Vec<String>,
        status: Option<StatusRef>,
    ) -> String {
        presentation_from(ISSUER, issuer_kp, email, holder, audience, warrant_audience, warrant_scopes, status)
    }

    #[allow(clippy::too_many_arguments)]
    fn presentation_from(
        issuer: &str,
        issuer_kp: &KeyPair,
        email: &str,
        holder: &str,
        audience: &str,
        warrant_audience: &str,
        warrant_scopes: Vec<String>,
        status: Option<StatusRef>,
    ) -> String {
        let access_kp = KeyPair::generate();
        let config_kp = KeyPair::generate();
        let access_cert = AccessCert::create(
            issuer, email, Holder::new(holder).unwrap(), &access_kp.public_key(),
            Duration::hours(24), issuer_kp, status.clone(),
        )
        .unwrap();
        let config_cert = DeviceCert::create(
            issuer, &config_kp.public_key(), Purpose::Authorization, Holder::new(holder).unwrap(),
            vec![email.to_string()], Duration::days(90), issuer_kp, None,
        )
        .unwrap();
        let warrant = Warrant::create(
            email, email, HolderMatcher::new(holder).unwrap(), warrant_audience, warrant_scopes,
            Duration::days(90), &config_kp, None,
        )
        .unwrap();
        let assertion = Assertion::create(audience, Duration::minutes(5), &access_kp).unwrap();
        format!(
            "{}~{}~{}~{}",
            access_cert.encoded(),
            assertion.encoded(),
            warrant.encoded(),
            config_cert.encoded()
        )
    }

    #[test]
    fn what_could_not_be_looked_up_is_told_from_what_is_false() {
        let later = |e: &str| ExchangeError::InvalidAssertion(e.into()).may_pass_later();
        for e in [
            "discovery failed: Discovery failed for a.test: no answer",
            "discovery failed: Discovery failed: too many new issuers are being looked up",
            "discovery failed: it took too long",
            "manager: discovery failed: x",
            "fallback discovery failed: x",
            "warrant status unavailable (fail-closed): the status list does not reach this index",
            "access cert status unavailable (fail-closed): fetch https://a.test/s: timed out",
            "registration: the registry at https://a.test/s did not resolve: x",
        ] {
            assert!(later(e), "{e}");
        }
        for e in ["access cert revoked", "issuer 'a.test' is not an accepted fallback", "Invalid signature", "issuer has no key", "access cert status.uri is refused: its host is not a public address"] {
            assert!(!later(e), "{e}");
        }
    }

    #[test]
    fn exchange_happy_path_user() {
        let issuer_kp = KeyPair::generate();
        let verifier = Verifier::new(AUDIENCE).trust_issuer(ISSUER, issuer_kp.public_key());
        let tokens = TokenStore::new(Duration::hours(1));

        let request = TokenRequest::new(presentation(
            &issuer_kp, "alice@example.com", "br.main", AUDIENCE, AUDIENCE,
            vec!["login".into()], None,
        ));
        let response = exchange(&verifier, &tokens, &request).unwrap();

        assert_eq!(response.token_type, "Bearer");
        assert!(response.access_token.starts_with(TOKEN_PREFIX));
        assert_eq!(response.email.as_deref(), Some("alice@example.com"));
        assert_eq!(response.holder.as_deref(), Some("br.main"));
        assert_eq!(response.scopes, None, "a login warrant carries no scope bound");
        assert_eq!(
            tokens.authenticate(&response.access_token).as_deref(),
            Some("alice@example.com")
        );
    }

    #[test]
    fn exchange_rejects_wrong_grant_type() {
        let issuer_kp = KeyPair::generate();
        let verifier = Verifier::new(AUDIENCE).trust_issuer(ISSUER, issuer_kp.public_key());
        let tokens = TokenStore::new(Duration::hours(1));

        let request = TokenRequest {
            grant_type: "authorization_code".to_string(),
            assertion: presentation(
                &issuer_kp, "alice@example.com", "br.main", AUDIENCE, AUDIENCE,
                vec![], None,
            ),
        };
        let err = exchange(&verifier, &tokens, &request).unwrap_err();
        assert_eq!(err.oauth_error(), "unsupported_grant_type");
    }

    #[test]
    fn exchange_rejects_wrong_audience_and_untrusted_issuer() {
        let issuer_kp = KeyPair::generate();
        let verifier = Verifier::new(AUDIENCE).trust_issuer(ISSUER, issuer_kp.public_key());
        let tokens = TokenStore::new(Duration::hours(1));

        // Assertion + warrant signed for someone else's audience
        let request = TokenRequest::new(presentation(
            &issuer_kp, "alice@example.com", "br.main",
            "https://evil.example.com", "https://evil.example.com", vec![], None,
        ));
        let err = exchange(&verifier, &tokens, &request).unwrap_err();
        assert_eq!(err.oauth_error(), "invalid_grant");

        // Issuer the RP doesn't trust (different keypair)
        let rogue_kp = KeyPair::generate();
        let request = TokenRequest::new(presentation(
            &rogue_kp, "alice@example.com", "br.main", AUDIENCE, AUDIENCE, vec![], None,
        ));
        let err = exchange(&verifier, &tokens, &request).unwrap_err();
        assert_eq!(err.oauth_error(), "invalid_grant");
    }

    #[test]
    fn warrant_for_other_audience_rejected() {
        let issuer_kp = KeyPair::generate();
        let verifier = Verifier::new(AUDIENCE).trust_issuer(ISSUER, issuer_kp.public_key());
        let tokens = TokenStore::new(Duration::hours(1));

        // Assertion targets us, warrant authorizes a different audience.
        let request = TokenRequest::new(presentation(
            &issuer_kp, "bot@example.com", "svc.agent", AUDIENCE,
            "https://other.example.com", vec![], None,
        ));
        let err = exchange(&verifier, &tokens, &request).unwrap_err();
        assert_eq!(err.oauth_error(), "invalid_grant");
    }

    #[test]
    fn agent_exchange_intersects_scopes() {
        let issuer_kp = KeyPair::generate();
        let verifier = Verifier::new(AUDIENCE)
            .trust_issuer(ISSUER, issuer_kp.public_key())
            .with_scopes(["post", "read", "admin"]);
        let tokens = TokenStore::new(Duration::hours(1));

        // Warrant grants post+delete; RP offers post+read+admin → token gets post.
        let request = TokenRequest::new(presentation(
            &issuer_kp, "bot@example.com", "svc.agent", AUDIENCE, AUDIENCE,
            vec!["post".into(), "delete".into()], None,
        ));
        let response = exchange(&verifier, &tokens, &request).unwrap();
        assert_eq!(response.email.as_deref(), Some("bot@example.com"));
        assert_eq!(response.holder.as_deref(), Some("svc.agent"));
        assert_eq!(response.scopes, Some(vec!["post".to_string()]));

        // Server-side grant carries the same bound.
        let grant = tokens.grant(&response.access_token).unwrap();
        assert_eq!(grant.holder.as_deref(), Some("svc.agent"));
        assert_eq!(grant.scopes, Some(vec!["post".to_string()]));

        // A warrant with no real (non-login) scopes is a plain login → no bound
        // (the holder model dropped the "unqualified agent → full set" rule).
        let request = TokenRequest::new(presentation(
            &issuer_kp, "bot@example.com", "svc.agent", AUDIENCE, AUDIENCE, vec![], None,
        ));
        let response = exchange(&verifier, &tokens, &request).unwrap();
        assert_eq!(response.scopes, None);
    }

    #[test]
    fn revoked_credential_rejected_via_status_cache() {
        use browserid_core::{StatusList, StatusListToken};
        let issuer_kp = KeyPair::generate();
        let uri = "https://browserid.example/.well-known/browserid-status";
        // Index 7 revoked.
        let list = StatusList::from_revoked(vec![7], 8);
        let token = StatusListToken::create(ISSUER, uri, &list, &issuer_kp).unwrap();
        let cache = std::sync::Arc::new(StatusCache::new());
        cache.insert(uri, token);

        let verifier = Verifier::new(AUDIENCE)
            .trust_issuer(ISSUER, issuer_kp.public_key())
            .with_status_cache(cache);
        let tokens = TokenStore::new(Duration::hours(1));

        // Presentation whose access cert carries the revoked index.
        let request = TokenRequest::new(presentation(
            &issuer_kp, "alice@example.com", "br.main", AUDIENCE, AUDIENCE,
            vec![], Some(StatusRef { uri: uri.into(), idx: 7 }),
        ));
        let err = exchange(&verifier, &tokens, &request).unwrap_err();
        assert_eq!(err.oauth_error(), "invalid_grant");

        // A clear index passes.
        let request = TokenRequest::new(presentation(
            &issuer_kp, "alice@example.com", "br.main", AUDIENCE, AUDIENCE,
            vec![], Some(StatusRef { uri: uri.into(), idx: 3 }),
        ));
        assert!(exchange(&verifier, &tokens, &request).is_ok());
    }

    #[test]
    fn primary_vouches_only_for_its_own_domain() {
        let primary_kp = KeyPair::generate();
        let verifier = Verifier::new(AUDIENCE).trust_primary("sandmill.example", primary_kp.public_key());

        // Its own domain: fine.
        let own = presentation_from(
            "sandmill.example", &primary_kp, "dan@sandmill.example", "br.main",
            AUDIENCE, AUDIENCE, vec![], None,
        );
        assert!(verifier.verify(&own).is_ok());

        // A perfectly-signed presentation for someone ELSE's domain: refused.
        let foreign = presentation_from(
            "sandmill.example", &primary_kp, "alice@gmail.example", "br.main",
            AUDIENCE, AUDIENCE, vec![], None,
        );
        let err = verifier.verify(&foreign).unwrap_err();
        assert!(err.to_string().contains("not authoritative"), "{err}");
    }

    #[test]
    fn declared_primary_domain_rejects_fallback_vouching() {
        let fallback_kp = KeyPair::generate();
        let primary_kp = KeyPair::generate();
        let verifier = Verifier::new(AUDIENCE)
            .trust_issuer("browserid.example", fallback_kp.public_key())
            .trust_primary("sandmill.example", primary_kp.public_key());

        // The fallback may vouch for a domain with no declared primary…
        let ok = presentation_from(
            "browserid.example", &fallback_kp, "bob@other.example", "br.main",
            AUDIENCE, AUDIENCE, vec![], None,
        );
        assert!(verifier.verify(&ok).is_ok());

        // …but not for a domain the RP knows runs a primary.
        let bad = presentation_from(
            "browserid.example", &fallback_kp, "dan@sandmill.example", "br.main",
            AUDIENCE, AUDIENCE, vec![], None,
        );
        let err = verifier.verify(&bad).unwrap_err();
        assert!(err.to_string().contains("not authoritative"), "{err}");
    }

    #[test]
    fn status_ref_without_cache_rejected_by_default() {
        let issuer_kp = KeyPair::generate();
        let uri = "https://browserid.example/.well-known/browserid-status";
        let pres = presentation(
            &issuer_kp, "alice@example.com", "br.main", AUDIENCE, AUDIENCE,
            vec![], Some(StatusRef { uri: uri.into(), idx: 3 }),
        );

        // No cache configured → a status-carrying presentation fails closed.
        let verifier = Verifier::new(AUDIENCE).trust_issuer(ISSUER, issuer_kp.public_key());
        let err = verifier.verify(&pres).unwrap_err();
        assert!(err.to_string().contains("no status cache"), "{err}");

        // Explicit (non-conformant) opt-out accepts it.
        let verifier = Verifier::new(AUDIENCE)
            .trust_issuer(ISSUER, issuer_kp.public_key())
            .without_status_checks();
        assert!(verifier.verify(&pres).is_ok());
    }

    #[test]
    fn unknown_status_fails_closed_by_default_and_fail_open_opts_out() {
        let issuer_kp = KeyPair::generate();
        let uri = "https://browserid.example/.well-known/browserid-status";
        let pres = presentation(
            &issuer_kp, "alice@example.com", "br.main", AUDIENCE, AUDIENCE,
            vec![], Some(StatusRef { uri: uri.into(), idx: 3 }),
        );

        // Cache configured but has no list for the uri → Unknown → reject.
        let cache = std::sync::Arc::new(StatusCache::new());
        assert!(cache.is_fail_closed(), "fail-closed is the default");
        let verifier = Verifier::new(AUDIENCE)
            .trust_issuer(ISSUER, issuer_kp.public_key())
            .with_status_cache(cache);
        let err = verifier.verify(&pres).unwrap_err();
        assert!(err.to_string().contains("fail-closed"), "{err}");

        // fail_open() degrades Unknown to TTL semantics.
        let cache = std::sync::Arc::new(StatusCache::new().fail_open());
        let verifier = Verifier::new(AUDIENCE)
            .trust_issuer(ISSUER, issuer_kp.public_key())
            .with_status_cache(cache);
        assert!(verifier.verify(&pres).is_ok());
    }

    #[test]
    fn challenge_advertises_scopes() {
        let verifier = Verifier::new(AUDIENCE).with_scopes(["post", "read"]);
        let header = verifier.challenge("https://api.example.com/token").to_header_value();
        assert!(header.contains("scopes=\"post read\""), "{header}");
        let parsed = browserid_core::RpChallenge::parse(&header).unwrap();
        assert_eq!(parsed.scopes, vec!["post", "read"]);
    }

    #[test]
    fn tokens_expire_and_revoke() {
        let tokens = TokenStore::new(Duration::seconds(-1)); // born expired
        let response = tokens.issue("bot@example.com");
        assert_eq!(tokens.authenticate(&response.access_token), None);

        let tokens = TokenStore::new(Duration::hours(1));
        let response = tokens.issue("bot@example.com");
        assert!(tokens.authenticate(&response.access_token).is_some());
        tokens.revoke(&response.access_token);
        assert_eq!(tokens.authenticate(&response.access_token), None);
    }

    #[test]
    fn challenge_and_metadata_shapes() {
        let verifier = Verifier::new(AUDIENCE);
        let header = verifier.challenge("https://api.example.com/token").to_header_value();
        assert!(header.starts_with("BrowserID "));
        assert!(header.contains("audience=\"https://api.example.com\""));

        let metadata = oauth_metadata("https://api.example.com", "https://api.example.com/token");
        assert_eq!(metadata["token_endpoint"], "https://api.example.com/token");
        assert_eq!(metadata["grant_types_supported"][0], GRANT_TYPE_ASSERTION);
    }

    #[test]
    fn check_within_bounds_staleness_by_fetch_time() {
        use browserid_core::{StatusList, StatusListToken};
        use std::time::Duration as StdDuration;
        let issuer_kp = KeyPair::generate();
        let uri = "https://browserid.example/.well-known/browserid-status";
        let clear = StatusRef { uri: uri.into(), idx: 3 };

        // A list fetched 60s ago, still well inside its own ttl + grace.
        let list = StatusList::from_revoked(vec![7], 8);
        let token = StatusListToken::create(ISSUER, uri, &list, &issuer_kp).unwrap();
        let cache = StatusCache::new();
        cache.insert_fetched_ago(uri, token, StdDuration::from_secs(60));

        // Plain check still trusts it — that is today's ttl+grace window…
        assert_eq!(cache.check(&clear), StatusVerdict::Valid);
        // …but a 15s bound calls it Unknown, so callers refresh.
        assert_eq!(cache.check_within(&clear, StdDuration::from_secs(15)), StatusVerdict::Unknown);
        // A looser bound accepts the same entry.
        assert_eq!(cache.check_within(&clear, StdDuration::from_secs(300)), StatusVerdict::Valid);
        assert!(cache.age(uri).unwrap() >= StdDuration::from_secs(60));
        assert_eq!(cache.age("https://other.example/status"), None);

        // Refetching (here: the caller's refresh landing a newer list that
        // revokes idx 3) resets the age, and the new bit is seen at once.
        let list = StatusList::from_revoked(vec![3, 7], 8);
        let token = StatusListToken::create(ISSUER, uri, &list, &issuer_kp).unwrap();
        cache.insert(uri, token);
        assert_eq!(cache.check_within(&clear, StdDuration::from_secs(15)), StatusVerdict::Revoked);
    }

    #[test]
    fn stale_by_age_still_usable_via_plain_check_when_refresh_fails() {
        use browserid_core::{StatusList, StatusListToken};
        use std::time::Duration as StdDuration;
        let issuer_kp = KeyPair::generate();
        let uri = "https://browserid.example/.well-known/browserid-status";
        let list = StatusList::from_revoked(vec![7], 8);
        let token = StatusListToken::create(ISSUER, uri, &list, &issuer_kp).unwrap();
        let cache = StatusCache::new();
        cache.insert_fetched_ago(uri, token, StdDuration::from_secs(120));

        let revoked = StatusRef { uri: uri.into(), idx: 7 };
        let clear = StatusRef { uri: uri.into(), idx: 3 };
        // Age-bounded verdicts are Unknown; the caller refreshes, that fails,
        // and the fallback plain check keeps serving the cached answers.
        assert_eq!(cache.check_within(&clear, StdDuration::from_secs(15)), StatusVerdict::Unknown);
        assert_eq!(cache.check(&clear), StatusVerdict::Valid);
        assert_eq!(cache.check(&revoked), StatusVerdict::Revoked);
    }

    #[test]
    fn insert_defaults_to_fresh_and_unchanged_for_existing_callers() {
        use browserid_core::{StatusList, StatusListToken};
        use std::time::Duration as StdDuration;
        let issuer_kp = KeyPair::generate();
        let uri = "https://browserid.example/.well-known/browserid-status";
        let list = StatusList::from_revoked(vec![7], 8);
        let token = StatusListToken::create(ISSUER, uri, &list, &issuer_kp).unwrap();
        let cache = StatusCache::new();
        cache.insert(uri, token);
        assert!(cache.age(uri).unwrap() < StdDuration::from_secs(1));
        assert_eq!(
            cache.check_within(&StatusRef { uri: uri.into(), idx: 7 }, StdDuration::from_secs(1)),
            StatusVerdict::Revoked
        );
    }

    // -----------------------------------------------------------------
    // Managed agents: the seven-object presentation (spec §6.1, one link).
    // -----------------------------------------------------------------

    mod managed {
        use super::*;
        use browserid_core::chain::{AgentRecord, AgentRegistration, MANAGE_AGENTS};
        use browserid_core::device::Binding;
        use browserid_core::discovery::SupportDocument;
        use browserid_core::{StatusList, StatusListToken};
        use browserid_verifier::{Discoverer, FallbackResult, VerifierError};

        const OWNER: &str = "dan@owner.example";
        const MANAGER: &str = "manager@manager.example";
        const AGENT: &str = "dan+buyer@agents.example";
        const REGISTRY: &str = "registry.example";
        const HOSTS: [&str; 4] = ["owner.example", "manager.example", "agents.example", REGISTRY];
        // (list host, index) per object, so a test can set exactly one bit.
        const ACCESS: (&str, u64) = ("agents.example", 7);
        const MANAGER_CERT: (&str, u64) = ("manager.example", 3);
        const REGISTRATION: (&str, u64) = (REGISTRY, 77);
        const WARRANT: (&str, u64) = (REGISTRY, 42);
        const OWNER_CERT: (&str, u64) = ("owner.example", 2);

        fn keep(v: &Verifier, lists: Vec<(String, StatusListToken)>) {
            for (uri, list) in lists {
                v.foreign_status_lists.insert(uri, list);
            }
        }

        fn list_uri(host: &str) -> String {
            format!("https://{host}/.well-known/browserid-status")
        }
        fn sref((host, idx): (&str, u64)) -> StatusRef {
            StatusRef { uri: list_uri(host), idx }
        }

        /// One issuer key per host, in `HOSTS` order.
        struct World {
            keys: Vec<KeyPair>,
        }

        impl World {
            fn new() -> Self {
                Self { keys: HOSTS.iter().map(|_| KeyPair::generate()).collect() }
            }
            fn key(&self, host: &str) -> &KeyPair {
                &self.keys[HOSTS.iter().position(|h| *h == host).unwrap()]
            }

            /// The seven objects: the grant passes on `read` and `write`,
            /// the agent record narrows to `read`. `registry_key` signs the
            /// registration; `manager_iss` issues the manager's config cert.
            fn chain_with(&self, registry_key: &KeyPair, manager_iss: &str) -> String {
                let (access, owner_config, manager_config) =
                    (KeyPair::generate(), KeyPair::generate(), KeyPair::generate());
                let access_cert = AccessCert::create(
                    "agents.example", AGENT, Holder::new("ag.one").unwrap(), &access.public_key(),
                    Duration::hours(24), self.key("agents.example"), Some(sref(ACCESS)),
                )
                .unwrap();
                let assertion = Assertion::create(AUDIENCE, Duration::minutes(5), &access).unwrap();
                let owner_cert = DeviceCert::create(
                    "owner.example", &owner_config.public_key(), Purpose::Authorization,
                    Holder::new("br.main").unwrap(), vec![OWNER.into()], Duration::days(90),
                    self.key("owner.example"), Some(sref(OWNER_CERT)),
                )
                .unwrap();
                let manager_cert = DeviceCert::create(
                    manager_iss, &manager_config.public_key(), Purpose::Authorization,
                    Holder::new("mg.main").unwrap(), vec![MANAGER.into()], Duration::days(90),
                    self.key(manager_iss), Some(sref(MANAGER_CERT)),
                )
                .unwrap();
                let grant = Warrant::create_v2(
                    OWNER, MANAGER, Binding::Holder { matcher: HolderMatcher::new("mg.*").unwrap() },
                    AUDIENCE, vec![MANAGE_AGENTS.into(), "read".into(), "write".into()],
                    Duration::days(90), &owner_config, sref(WARRANT),
                )
                .unwrap();
                let registration = AgentRegistration::create(
                    REGISTRY, OWNER, MANAGER, AGENT, sref(REGISTRATION), registry_key,
                )
                .unwrap();
                let record = AgentRecord::create(
                    &grant, &registration, HolderMatcher::new("ag.*").unwrap(), vec!["read".into()],
                    Duration::hours(24), &manager_config,
                )
                .unwrap();
                [
                    access_cert.encoded(), assertion.encoded(), record.encoded(), manager_cert.encoded(),
                    registration.encoded(), grant.encoded(), owner_cert.encoded(),
                ]
                .join("~")
            }
            fn chain(&self) -> String {
                self.chain_with(self.key(REGISTRY), "manager.example")
            }

            /// Each host's signed status list, with `revoked` set on its host's.
            fn lists(&self, revoked: Option<(&str, u64)>) -> Vec<(String, StatusListToken)> {
                HOSTS
                    .iter()
                    .map(|host| {
                        let bits = revoked.filter(|(h, _)| h == host).map(|(_, i)| i);
                        let uri = list_uri(host);
                        let tok = StatusListToken::create(
                            host, &uri, &StatusList::from_revoked(bits, 1024), self.key(host),
                        )
                        .unwrap();
                        (uri, tok)
                    })
                    .collect()
            }

            /// The pinned-key verifier: every host a primary, lists in a cache.
            fn pinned(&self, revoked: Option<(&str, u64)>, skip: Option<&str>) -> Verifier {
                let cache = std::sync::Arc::new(StatusCache::new());
                for (uri, tok) in self.lists(revoked) {
                    cache.insert(&uri, tok);
                }
                let mut v = Verifier::new(AUDIENCE).with_scopes(["read", "write"]).with_status_cache(cache);
                for host in HOSTS.iter().filter(|h| Some(**h) != skip) {
                    v = v.trust_primary(*host, self.key(host).public_key());
                }
                v
            }

            /// The DNSSEC-path verifier, its foreign-list cache seeded as after
            /// one authenticated fetch of each list.
            fn dnssec(&self, revoked: Option<(&str, u64)>) -> Verifier {
                let v = Verifier::new(AUDIENCE);
                keep(&v, self.lists(revoked));
                v
            }
            fn disc(&self, bogus: Option<&'static str>) -> Mock {
                Mock {
                    primaries: HOSTS.iter().map(|h| (h.to_string(), self.key(h).public_key())).collect(),
                    bogus,
                    expires: Some(chrono::Utc::now().timestamp() as u64 + 3600),
                    asked: Default::default(),
                }
            }
        }

        /// Scripted discovery: each host a primary with its own key; `bogus`
        /// fails DNSSEC validation; anything else has no record.
        struct Mock {
            primaries: HashMap<String, PublicKey>,
            bogus: Option<&'static str>,
            expires: Option<u64>,
            asked: std::sync::Mutex<Vec<String>>,
        }
        impl Mock {
            fn asked(&self) -> usize {
                self.names().len()
            }
            /// Which domains were asked for since the last time.
            fn names(&self) -> Vec<String> {
                std::mem::take(&mut *self.asked.lock().unwrap())
            }
        }
        impl Discoverer for Mock {
            fn discover(
                &self,
                domain: &str,
            ) -> impl std::future::Future<Output = Result<FallbackResult, VerifierError>> + Send {
                self.asked.lock().unwrap().push(domain.to_string());
                let r = match self.primaries.get(domain) {
                    Some(k) if self.bogus != Some(domain) => Ok(FallbackResult {
                        document: SupportDocument::new().with_discovered_key(k.clone()),
                        authoritative_domain: domain.to_string(),
                        is_primary: true,
                        serving_host: None,
                        expires: self.expires,
                    }),
                    _ => Err(VerifierError::DnssecValidationFailed { domain: domain.to_string() }),
                };
                async move {
                    tokio::task::yield_now().await;
                    r
                }
            }
        }

        async fn verify_dnssec_mocked(
            v: &Verifier,
            presentation: &str,
            disc: &Mock,
        ) -> Result<VerifiedIdentity, ExchangeError> {
            let no_own_list = |_: u64| Err("RP has no own status list".to_string());
            let status = browserid_verifier::StatusCtx {
                own_uri: String::new(),
                is_own_revoked: &no_own_list,
                cache: &v.foreign_status_lists,
                allow_private_hosts: false,
            };
            v.verify_with_discoverer(presentation, disc, &[], status).await
        }

        fn assert_managed(id: &VerifiedIdentity) {
            assert_eq!(id.email, OWNER, "the owner stays the attributed identity");
            assert_eq!(id.issuer, "owner.example");
            assert_eq!(id.actor, AGENT);
            assert_eq!(id.grantee, AGENT);
            assert_eq!(id.grantee_issuer, "agents.example");
            assert_eq!(id.manager.as_deref(), Some(MANAGER));
            assert_eq!(id.holder.as_str(), "ag.one");
            // The agent record's scopes, not the grant's: no `write`, no marker.
            assert_eq!(id.scopes, vec!["read".to_string()]);
            assert_eq!(id.scope_entries, vec![ScopeEntry::from("read")]);
            assert_eq!(id.warrant_status, Some(sref(WARRANT)));
            assert_eq!(
                id.status_refs,
                vec![sref(ACCESS), sref(OWNER_CERT), sref(WARRANT), sref(MANAGER_CERT), sref(REGISTRATION)]
            );
        }

        #[test]
        fn seven_objects_verify_on_the_pinned_path() {
            let w = World::new();
            assert_managed(&w.pinned(None, None).verify(&w.chain()).unwrap());
        }

        #[tokio::test]
        async fn seven_objects_verify_on_the_dnssec_path() {
            let w = World::new();
            let id = verify_dnssec_mocked(&w.dnssec(None), &w.chain(), &w.disc(None)).await.unwrap();
            assert_managed(&id);
        }

        const KEEP: std::time::Duration = std::time::Duration::from_secs(60);

        #[tokio::test]
        async fn kept_issuers_are_looked_up_once() {
            let w = World::new();
            let (v, disc) = (w.dnssec(None).keep_issuers(KEEP), w.disc(None));
            for asked in [HOSTS.len(), 0] {
                assert_managed(&verify_dnssec_mocked(&v, &w.chain(), &disc).await.unwrap());
                assert_eq!(disc.asked(), asked);
            }
            // Not unless asked for.
            let v = w.dnssec(None);
            for _ in 0..2 {
                verify_dnssec_mocked(&v, &w.chain(), &disc).await.unwrap();
                assert!(disc.asked() >= HOSTS.len());
            }
        }

        #[tokio::test]
        async fn an_issuers_new_key_works_at_once() {
            let (old, new) = (World::new(), World::new());
            let v = old.dnssec(None).keep_issuers(KEEP);
            verify_dnssec_mocked(&v, &old.chain(), &old.disc(None)).await.unwrap();
            // Every issuer has another key, and lists signed by it.
            keep(&v, new.lists(None));
            assert_managed(&verify_dnssec_mocked(&v, &new.chain(), &new.disc(None)).await.unwrap());
            // And what the old keys signed is refused from then on.
            assert!(verify_dnssec_mocked(&v, &old.chain(), &new.disc(None)).await.is_err());
        }

        #[tokio::test]
        async fn kept_issuers_run_out() {
            let w = World::new();
            // With their time, and with their proof; one without is not kept.
            let now = chrono::Utc::now().timestamp() as u64;
            for (keep, expires) in [(std::time::Duration::ZERO, Some(now + 3600)), (KEEP, Some(now)), (KEEP, None)] {
                let v = w.dnssec(None).keep_issuers(keep);
                let mut disc = w.disc(None);
                disc.expires = expires;
                for _ in 0..2 {
                    verify_dnssec_mocked(&v, &w.chain(), &disc).await.unwrap();
                    assert!(disc.asked() >= HOSTS.len(), "{keep:?} {expires:?}");
                }
            }
        }

        #[tokio::test]
        async fn revocation_is_checked_with_kept_issuers() {
            let w = World::new();
            let (v, disc) = (w.dnssec(None).keep_issuers(KEEP), w.disc(None));
            let pres = w.chain();
            verify_dnssec_mocked(&v, &pres, &disc).await.unwrap();
            keep(&v, w.lists(Some(WARRANT)));
            let err = verify_dnssec_mocked(&v, &pres, &disc).await.unwrap_err();
            assert!(err.to_string().ends_with(" revoked"), "{err}");
        }

        /// A lookup that fails is remembered for a moment, no longer.
        #[tokio::test]
        async fn a_failed_lookup_is_soon_forgotten() {
            let w = World::new();
            let mut v = w.dnssec(None).keep_issuers(KEEP);
            v.issuers.as_mut().unwrap().forget_failures_after(std::time::Duration::from_millis(300));
            let (down, up) = (w.disc(Some("manager.example")), w.disc(None));
            assert!(verify_dnssec_mocked(&v, &w.chain(), &down).await.is_err());
            down.asked();
            assert!(verify_dnssec_mocked(&v, &w.chain(), &down).await.is_err());
            assert!(!down.names().contains(&"manager.example".into()));
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            assert_managed(&verify_dnssec_mocked(&v, &w.chain(), &up).await.unwrap());
        }

        /// A stranger's presentation naming kept issuers has them looked up
        /// once more at most, and what is kept outlives a failed lookup.
        #[tokio::test]
        async fn a_strangers_presentations_do_not_undo_what_is_kept() {
            let (w, stranger) = (World::new(), World::new());
            let (v, disc) = (w.dnssec(None).keep_issuers(KEEP), w.disc(None));
            verify_dnssec_mocked(&v, &w.chain(), &disc).await.unwrap();
            disc.asked();
            for _ in 0..20 {
                assert!(!verify_dnssec_mocked(&v, &stranger.chain(), &disc).await.unwrap_err().may_pass_later());
            }
            // Found out at the first certificate, by its issuer alone.
            assert_eq!(disc.names(), ["agents.example"]);
            // The attester does not answer: nothing kept is lost.
            let none = Mock { primaries: HashMap::new(), ..w.disc(None) };
            verify_dnssec_mocked(&v, &stranger.chain(), &none).await.unwrap_err();
            assert_managed(&verify_dnssec_mocked(&v, &w.chain(), &none).await.unwrap());
        }

        /// Something that is not even consistent in itself, or not for here,
        /// has nobody looked up.
        #[tokio::test]
        async fn what_cannot_verify_has_nobody_looked_up() {
            let w = World::new();
            let (v, disc) = (w.dnssec(None).keep_issuers(KEEP), w.disc(None));
            let (a, b) = (w.chain(), w.chain());
            let (a, b): (Vec<&str>, Vec<&str>) = (a.split('~').collect(), b.split('~').collect());
            // Another's assertion, record, grant.
            for i in [1, 2, 5] {
                let mut parts = a.clone();
                parts[i] = b[i];
                verify_dnssec_mocked(&v, &parts.join("~"), &disc).await.unwrap_err();
            }
            let elsewhere = Verifier { audience: "https://elsewhere.example".into(), ..w.dnssec(None) };
            verify_dnssec_mocked(&elsewhere, &w.chain(), &disc).await.unwrap_err();
            assert_eq!(disc.asked(), 0);
        }

        /// Issuers never seen before get so many lookups and no more; those
        /// seen before go on.
        #[tokio::test]
        async fn made_up_issuers_do_not_use_up_the_lookups() {
            let w = World::new();
            let (v, disc) = (w.dnssec(None).keep_issuers(KEEP), w.disc(None));
            verify_dnssec_mocked(&v, &w.chain(), &disc).await.unwrap();
            disc.asked();
            let kept = v.issuers.as_ref().unwrap();
            for i in 0..100 {
                assert!(kept.over(&disc, &[]).discover(&format!("{i}.evil.example")).await.is_err());
            }
            assert!(disc.asked() < 10);
            assert_managed(&verify_dnssec_mocked(&v, &w.chain(), &disc).await.unwrap());
            // An accepted fallback is not new.
            assert!(kept.over(&disc, &["fallback.example".into()]).discover("fallback.example").await.is_err());
            assert_eq!(disc.names(), ["fallback.example"]);
        }

        #[tokio::test]
        async fn those_who_ask_at_once_share_a_lookup() {
            let w = World::new();
            let (v, disc) = (w.dnssec(None).keep_issuers(KEEP), w.disc(None));
            let kept = v.issuers.as_ref().unwrap();
            let ask = || async { kept.over(&disc, &[]).discover("owner.example").await.map(|_| ()) };
            let (a, b, c) = tokio::join!(ask(), ask(), ask());
            assert!(a.is_ok() && b.is_ok() && c.is_ok());
            assert_eq!(disc.asked(), 1);
        }

        /// Serves whatever text it is given last, at any path.
        async fn served() -> (String, std::sync::Arc<std::sync::Mutex<String>>) {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let host = listener.local_addr().unwrap().to_string();
            let text = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
            let now = text.clone();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = listener.accept().await {
                    let _ = s.read(&mut [0; 4096]).await;
                    let body = now.lock().unwrap().clone();
                    let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await;
                }
            });
            (host, text)
        }

        /// What is revoked now is told by the list as it is now, also when
        /// its issuer has just begun to sign with another key.
        #[tokio::test]
        async fn revoked_now_reads_the_list_and_follows_a_new_key() {
            let (host, text) = served().await;
            let uri = format!("http://{host}/list");
            let serve = |key: &KeyPair, revoked: Vec<u64>| {
                *text.lock().unwrap() = StatusListToken::create(&host, &uri, &StatusList::from_revoked(revoked, 64), key).unwrap().encoded().to_string();
            };
            let disc = |key: &KeyPair| Mock { primaries: HashMap::from([(host.clone(), key.public_key())]), bogus: None, expires: Some(chrono::Utc::now().timestamp() as u64 + 3600), asked: Default::default() };
            let refs = [StatusRef { uri: uri.clone(), idx: 3 }, StatusRef { uri: uri.clone(), idx: 4 }, StatusRef { uri: uri.clone(), idx: 4000 }];
            let v = Verifier::new("https://rp.example").allow_private_status_hosts().keep_issuers(KEEP);

            let (old, new) = (KeyPair::generate(), KeyPair::generate());
            let first = disc(&old);
            serve(&old, vec![]);
            assert_eq!(v.revoked_by(&refs, &first).await, [Some(false), Some(false), None]);
            serve(&old, vec![3]);
            assert_eq!(v.revoked_by(&refs[..2], &first).await, [Some(true), Some(false)]);
            assert!(first.asked() <= 2);

            // The new key: the issuer is looked up again, and at once.
            let kept = Verifier::new("https://rp.example").allow_private_status_hosts().keep_issuers(KEEP);
            serve(&old, vec![]);
            assert_eq!(kept.revoked_by(&refs[..1], &first).await, [Some(false)]);
            serve(&new, vec![3]);
            assert_eq!(kept.revoked_by(&refs[..1], &disc(&new)).await, [Some(true)]);
            // Signed by nobody's key: that is no answer, and spoils nothing.
            serve(&KeyPair::generate(), vec![]);
            assert_eq!(kept.revoked_by(&refs[..1], &disc(&new)).await, [None]);
            serve(&new, vec![3]);
            assert_eq!(kept.revoked_by(&refs[..1], &disc(&new)).await, [Some(true)]);
        }

        /// A list that does not reach the index proves nothing.
        #[tokio::test]
        async fn a_list_too_short_refuses() {
            let w = World::new();
            let v = w.dnssec(None);
            let uri = list_uri(REGISTRY);
            let short = StatusListToken::create(REGISTRY, &uri, &StatusList::from_revoked([], 8), w.key(REGISTRY)).unwrap();
            v.foreign_status_lists.insert(uri, short);
            let err = verify_dnssec_mocked(&v, &w.chain(), &w.disc(None)).await.unwrap_err();
            assert!(err.to_string().contains("does not reach") && err.may_pass_later(), "{err}");
        }

        /// The token is the owner's, bounded by the agent record's scopes.
        #[test]
        fn exchange_issues_for_the_owner_with_the_records_scopes() {
            let w = World::new();
            let tokens = TokenStore::new(Duration::hours(1));
            let response =
                exchange(&w.pinned(None, None), &tokens, &TokenRequest::new(w.chain())).unwrap();
            assert_eq!(response.email.as_deref(), Some(OWNER));
            assert_eq!(response.holder.as_deref(), Some("ag.one"));
            assert_eq!(response.scopes, Some(vec!["read".to_string()]));
        }

        #[tokio::test]
        async fn each_of_the_five_status_bits_refuses() {
            let w = World::new();
            let pres = w.chain();
            for bit in [ACCESS, MANAGER_CERT, REGISTRATION, WARRANT, OWNER_CERT] {
                let err = w.pinned(Some(bit), None).verify(&pres).unwrap_err();
                assert!(err.to_string().contains("credential revoked"), "pinned, {bit:?}: {err}");

                let err = verify_dnssec_mocked(&w.dnssec(Some(bit)), &pres, &w.disc(None)).await.unwrap_err();
                assert!(err.to_string().ends_with(" revoked"), "dnssec, {bit:?}: {err}");
            }
            // Another bit on the registry's list refuses nothing.
            assert!(w.pinned(Some((REGISTRY, 500)), None).verify(&pres).is_ok());
            assert!(verify_dnssec_mocked(&w.dnssec(Some((REGISTRY, 500))), &pres, &w.disc(None)).await.is_ok());
        }

        /// The two refs a link adds are as mandatory as the other three: with
        /// no status cache at all, a presentation carrying refs is refused.
        #[test]
        fn seven_objects_without_a_status_cache_are_refused() {
            let w = World::new();
            let mut v = Verifier::new(AUDIENCE);
            for host in HOSTS {
                v = v.trust_primary(host, w.key(host).public_key());
            }
            assert!(v.verify(&w.chain()).is_err());
        }

        #[tokio::test]
        async fn unresolvable_manager_issuer_refuses() {
            let w = World::new();
            let pres = w.chain();
            let err = w.pinned(None, Some("manager.example")).verify(&pres).unwrap_err();
            assert_eq!(err.oauth_error(), "invalid_grant");

            let err = verify_dnssec_mocked(&w.dnssec(None), &pres, &w.disc(Some("manager.example")))
                .await
                .unwrap_err();
            assert!(err.to_string().contains("manager: discovery failed") && err.may_pass_later(), "{err}");
        }

        /// A manager's issuer must be authoritative for the manager, as the
        /// other two are for theirs: another primary's cert for the manager
        /// is well signed and refused.
        #[tokio::test]
        async fn manager_issuer_must_be_authoritative_for_the_manager() {
            let w = World::new();
            let pres = w.chain_with(w.key(REGISTRY), "agents.example");
            let err = w.pinned(None, None).verify(&pres).unwrap_err();
            assert!(
                err.to_string().contains("issuer 'agents.example' is not authoritative for 'manager@manager.example'"),
                "{err}"
            );
            let err = verify_dnssec_mocked(&w.dnssec(None), &pres, &w.disc(None)).await.unwrap_err();
            assert!(err.to_string().contains("issuer 'agents.example' is not an accepted fallback"), "{err}");
        }

        #[tokio::test]
        async fn unresolvable_registry_host_refuses() {
            let w = World::new();
            let pres = w.chain();
            // Pinned: the registry host has no pinned key.
            let err = w.pinned(None, Some(REGISTRY)).verify(&pres).unwrap_err();
            assert!(err.to_string().contains("registry.example"), "{err}");

            let err = verify_dnssec_mocked(&w.dnssec(None), &pres, &w.disc(Some(REGISTRY))).await.unwrap_err();
            assert!(err.to_string().contains("registration: the registry at https://registry.example/.well-known/browserid-status did not resolve") && err.may_pass_later(), "{err}");
        }

        #[tokio::test]
        async fn registration_signed_by_another_key_refuses() {
            let w = World::new();
            let pres = w.chain_with(w.key("manager.example"), "manager.example");
            assert!(w.pinned(None, None).verify(&pres).is_err());
            assert!(verify_dnssec_mocked(&w.dnssec(None), &pres, &w.disc(None)).await.is_err());
        }

        /// Four objects: `actor` is the grantee, there is no manager, and the
        /// refs are the three there always were.
        #[test]
        fn four_objects_have_no_manager() {
            let issuer_kp = KeyPair::generate();
            let verifier = Verifier::new(AUDIENCE)
                .trust_issuer(ISSUER, issuer_kp.public_key())
                .without_status_checks();
            let status = StatusRef { uri: list_uri(ISSUER), idx: 3 };
            let id = verifier
                .verify(&presentation(
                    &issuer_kp, "alice@example.com", "br.main", AUDIENCE, AUDIENCE,
                    vec!["login".into()], Some(status.clone()),
                ))
                .unwrap();
            assert_eq!(id.email, "alice@example.com");
            assert_eq!(id.actor, id.grantee);
            assert_eq!(id.manager, None);
            assert_eq!(id.status_refs, vec![status]);
        }
    }
}
