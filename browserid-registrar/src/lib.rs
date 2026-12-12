//! # browserid-registrar
//!
//! The **registrar** role of the agent-identity protocol, unbundled from the
//! broker (bean 1pnf): the provisioning-cert registry, endorsement signing,
//! the warrant consent flow + per-delegator warrant registry, and the signed
//! revocation status list.
//!
//! v2 conflated three roles under "broker": fallback IdP, mediator/UX, and
//! the registrar. This crate is only the third — packaged so any IdP can
//! self-host it (default: your registrar is the IdP that roots your
//! identity), while browserid.me offers the same component as the managed
//! product. **You manage your agents where your identity lives.**
//!
//! ## Embedding
//!
//! The host keeps accounts and sessions; the registrar asks for them through
//! [`RegistrarHost`] and persists its own records through [`RegistrarStore`]:
//!
//! ```ignore
//! let registrar = Arc::new(RegistrarState {
//!     domain: "id.example.com".into(),
//!     keypair,                       // signs endorsements + the status list
//!     enabled: true,
//!     store,                         // Arc<dyn RegistrarStore>
//!     host,                          // Arc<dyn RegistrarHost>
//! });
//! let app = my_idp_router.merge(browserid_registrar::router(registrar));
//! ```
//!
//! The router serves the wire-stable paths (`/provision/endorse`,
//! `/warrant/request`, `/warrant/poll`, the `/wsapi/*` browser API, and
//! `/.well-known/browserid-status`). The consent/key-management UI remains
//! host-served for now (the broker's `/consent` + `/account` pages are the
//! reference implementation).

use std::sync::Arc;

use axum::routing::{get, post};
use axum::Router;
use browserid_core::KeyPair;

pub mod agent_provision;
pub mod agents;
pub mod account;
pub mod api;
pub mod approvals;
pub mod session;
pub mod consent;
pub mod error;
pub mod holders;
pub mod host;
pub mod models;
pub mod policy;
pub mod registry;
mod store;

pub use error::RegistrarError;
pub use host::{AgentIdentity, AuthedUser, RegistrarHost};
pub use consent::scope_fingerprint;
pub use registry::valid_agent_name;
pub use store::{RegistrarStore, StoreResult};

/// An agent identity's email is simply `<name>@<domain-of the owner's email>`.
/// The `name` is the FULL local-part carried verbatim in the provisioning-cert
/// constraint (no translation): `vthunder+claude@gmail.com`, `claude@sandmill.org`,
/// or `danmills+claude@sandmill.org`. What names are *permitted* is enforced by
/// [`agent_name_allowed`], not by rewriting here.
pub fn agent_identity_email(delegator_email: &str, name: &str) -> String {
    let domain = browserid_core::identity::email_domain(delegator_email).unwrap_or("");
    format!("{name}@{domain}")
}

/// Which agent-identity local-parts a delegator may mint — the anti-squatting
/// rule, enforced when a provisioning cert is registered and again before any
/// cert is stamped:
///
/// - **Fallback IdP** — the owner's email domain differs from the IdP that
///   rooted them (e.g. a gmail address vouched by the broker): the name MUST
///   sub-address the owner's own verified email, i.e. start with `<owner-local>+`
///   and carry something after it. So you can only ever mint under an address you
///   proved you control; `victim@gmail.com` or someone else's `alice+x` is
///   impossible.
/// - **Primary / native-domain IdP** — the owner owns the domain: any non-empty
///   local-part is allowed (bare `claude` or `owner+claude`); that domain runs
///   its own namespace.
pub fn agent_name_allowed(name: &str, delegator_email: &str, idp_domain: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let (local, domain) = match browserid_core::identity::email_parts(delegator_email) {
        Some(x) => x,
        None => return false,
    };
    if domain.eq_ignore_ascii_case(idp_domain) {
        true // primary / native-domain owner: their own domain's namespace
    } else {
        // Fallback owner: must be `<owner-local>+<something>`.
        let prefix = format!("{local}+");
        name.len() > prefix.len()
            && name
                .get(..prefix.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(&prefix))
    }
}

/// Resolves a foreign IdP's identity key (DNSSEC-rooted discovery) so the
/// registrar can verify the agent certificate on an **external** warrant
/// request — a service agent certified by its own IdP asking a delegator
/// rooted here to warrant it (`agent_cert~R`, spec §6.6). The host wires in
/// its discovery stack; a `None` resolver on [`RegistrarState`] means
/// external requests are refused.
pub trait IssuerKeyResolver: Send + Sync {
    fn resolve_issuer_key<'a>(
        &'a self,
        domain: &'a str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<browserid_core::IssuerKeys, RegistrarError>>
                + Send
                + 'a,
        >,
    >;

    /// The key plus the domain's DNSSEC-published serving host (`host=`),
    /// when its §7 surface is delegated elsewhere (hosted primaries, g5qt).
    /// The host comes from the SAME validated record as the key, so origins
    /// derived from it carry the same trust. Default: key only — simple
    /// test resolvers need not implement it.
    fn resolve_issuer<'a>(
        &'a self,
        domain: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<ResolvedIssuer, RegistrarError>> + Send + 'a>,
    > {
        Box::pin(async move {
            Ok(ResolvedIssuer {
                keys: self.resolve_issuer_key(domain).await?,
                serving_host: None,
            })
        })
    }
}

/// A resolved issuer: its keys + optional `host=` serving host.
pub struct ResolvedIssuer {
    pub keys: browserid_core::IssuerKeys,
    pub serving_host: Option<String>,
}

/// Fetches an audience-proof document (spec §7.5): the body published at
/// `https://<audience-origin>/.well-known/browserid-audience-proof/<request_id>`.
/// The host wires in its HTTP stack, which MUST enforce the fetch rules —
/// TLS, redirects refused, connections only to public unicast addresses,
/// short timeout, small body cap — fail-closed. The registrar compares the
/// returned body against the challenge (byte-for-byte after stripping
/// trailing ASCII whitespace). A `None` fetcher on [`RegistrarState`] means
/// connection/authoring record requests are refused.
pub trait AudienceProofFetcher: Send + Sync {
    fn fetch_proof<'a>(
        &'a self,
        origin: &'a str,
        request_id: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<String, RegistrarError>> + Send + 'a>,
    >;
}

/// Everything the registrar needs from its deployment.
pub struct RegistrarState {
    /// The registrar's own domain (endorsement issuer, status-list subject,
    /// consent-page origin).
    pub domain: String,
    /// Signs endorsements and the status list. For a self-hosting IdP this
    /// is the IdP key — endorser and issuer collapse.
    pub keypair: KeyPair,
    /// Every key the issuer publishes (signing key plus rotation overlap):
    /// what its own certs are verified under.
    pub issuer_keys: browserid_core::IssuerKeys,
    /// Master switch (the broker gates this on `agent_provisioning_enabled`).
    pub enabled: bool,
    pub store: Arc<dyn RegistrarStore>,
    pub host: Arc<dyn RegistrarHost>,
    /// Foreign-IdP key discovery for external warrant requests (§6.6);
    /// `None` refuses them.
    pub issuer_resolver: Option<Arc<dyn IssuerKeyResolver>>,
    /// Audience-proof fetching for connection/authoring record requests
    /// (spec §7.5); `None` refuses them (and the host should not advertise
    /// record-grant support).
    pub proof_fetcher: Option<Arc<dyn AudienceProofFetcher>>,
    /// Per-origin rate limiter for record requests (spec §7.5 SHOULD).
    pub record_request_limiter: consent::RecordRequestLimiter,
    /// Full core §6 presentation verification + fail-closed status checking
    /// for the registry API token lane (registry-api-v1 §3). The host wires
    /// in its verification stack; `None` refuses the token exchange.
    pub presentation_verifier: Option<Arc<dyn api::PresentationVerifier>>,
    /// Single-use tracking for the token lane: request-proof `jti`s and
    /// exchange assertions (registry-api-v1 §3.1/§3.2).
    pub api_replay: api::ReplayCache,
    /// The login page (registry-api-v1 §4.2 `login_page`), absolute URL.
    /// `None` = only `stored_key` logins are possible.
    pub login_page_url: Option<String>,
}

/// The registrar's routes, ready to merge into a host router.
pub fn router(state: Arc<RegistrarState>) -> Router {
    // Registry API v1 (registry-api-v1 spec): the token lane. Bodies are
    // capped API-wide (§3.1 abuse controls); auth is header-borne, so the
    // cookie surface's CSRF machinery does not exist here.
    let api_v1 = Router::new()
        .route("/api/v1/accounts", post(account::create))
        .route("/api/v1/accounts/lookup", post(account::lookup))
        .route("/api/v1/login", post(account::login))
        .route("/api/v1/login-keys", get(account::list_login_keys))
        .route("/api/v1/login-keys/revoke", post(account::revoke_login_key))
        .route("/api/v1/login-keys/rename", post(account::rename_login_key))
        .route("/api/v1/session/end", post(session::end_session))
        .route("/api/v1/account/attach", post(account::attach))
        .route("/api/v1/account/detach", post(account::detach))
        .route("/api/v1/account/delete", post(account::delete))
        .route("/api/v1/account/policy", get(account::get_policy).put(account::put_policy))
        .route("/api/v1/approvals", get(approvals::list).post(approvals::open))
        .route("/api/v1/approvals/:id", get(approvals::poll))
        .route("/api/v1/approvals/:id/cancel", post(approvals::cancel))
        .route("/api/v1/approvals/approve", post(approvals::approve))
        .route("/api/v1/approvals/deny", post(approvals::deny))
        .route("/api/v1/requests", get(api::list_requests).post(api::file_request))
        .route("/api/v1/requests/:code", get(api::poll_request))
        .route("/api/v1/requests/claim", post(api::claim_request))
        .route("/api/v1/requests/respond", post(api::respond))
        .route("/api/v1/warrants", get(api::list_warrants))
        .route("/api/v1/warrants/register", post(api::register_warrant))
        .route("/api/v1/warrants/revoke", post(api::revoke_warrant))
        .route("/api/v1/warrants/allocate_status", post(api::allocate_status))
        .route("/api/v1/agents/register", post(agents::register))
        .route("/api/v1/agents/retire", post(agents::retire))
        .route("/api/v1/agents/revoke", post(agents::revoke))
        .route("/api/v1/certs", get(api::list_certs))
        .route("/api/v1/certs/revoke", post(api::revoke_cert))
        .route("/api/v1/holders", get(api::list_holders))
        .route("/api/v1/holders/rename", post(api::rename_holder))
        .route("/api/v1/holders/forget", post(api::forget_holder))
        .route("/api/v1/namespaces/rename", post(api::rename_namespace))
        .layer(axum::middleware::from_fn(session::buffer_body))
        .layer(axum::extract::DefaultBodyLimit::max(api::API_BODY_LIMIT));
    Router::new()
        .merge(api_v1)
        // Paired agent provisioning (device-grant bootstrap, 74u1):
        .route("/agent-provision/request", post(agent_provision::request))
        .route("/agent-provision/poll", post(agent_provision::poll))
        .route("/agent-provision/info", post(agent_provision::info))
        .route("/agent-provision/resolve", post(agent_provision::resolve))
        .route("/agent-provision/prepare", post(agent_provision::prepare))
        .route("/agent-provision/complete", post(agent_provision::complete))
        // Agent-facing consent flow (device-cert model): raise + poll.
        .route("/warrant/request", post(consent::warrant_request))
        .route("/warrant/poll", post(consent::warrant_poll))
        // Admission-record flows (spec §7.5): audience-raised connection
        // grant requests + grantor-initiated authoring ceremonies. Poll is
        // shared with /warrant/poll ({request_id} is accepted as the code).
        .route("/warrant/record-request", post(consent::record_request))
        // Warrant registry (jipx):
        // Signed revocation status list (core §6.4): a public, signed
        // artifact read cross-origin — include.js's page-side revocation
        // poll lands here via the broker's /status/proxy redirect, so it
        // needs non-credentialed CORS (audit L9: the ONLY registrar route
        // that answers cross-origin; everything else is same-origin or
        // server-to-server).
        .route(
            "/.well-known/browserid-status",
            get(consent::status_list).layer(
                tower_http::cors::CorsLayer::new()
                    .allow_origin(tower_http::cors::Any)
                    .allow_methods([axum::http::Method::GET]),
            ),
        )
        .with_state(state)
}

#[cfg(test)]
mod email_rule_tests {
    use super::{agent_identity_email, agent_name_allowed};

    #[test]
    fn email_is_name_at_owner_domain() {
        // No translation: the name is the full local-part, appended to the
        // owner's own email domain — same rule on any IdP.
        assert_eq!(agent_identity_email("vthunder@gmail.com", "vthunder+claude"),
                   "vthunder+claude@gmail.com");
        assert_eq!(agent_identity_email("dan@sandmill.org", "claude"), "claude@sandmill.org");
        assert_eq!(agent_identity_email("dan@sandmill.org", "dan+claude"), "dan+claude@sandmill.org");
    }

    #[test]
    fn fallback_names_must_subaddress_the_owner() {
        // Fallback (email domain != IdP): must be `<owner-local>+<something>`.
        assert!(agent_name_allowed("vthunder+claude", "vthunder@gmail.com", "browserid.me"));
        assert!(agent_name_allowed("vthunder+svc+abc", "vthunder@gmail.com", "browserid.me")); // may contain more '+'
        assert!(!agent_name_allowed("claude", "vthunder@gmail.com", "browserid.me")); // bare -> rejected
        assert!(!agent_name_allowed("victim", "vthunder@gmail.com", "browserid.me"));
        assert!(!agent_name_allowed("mallory+x", "vthunder@gmail.com", "browserid.me")); // someone else's prefix
        assert!(!agent_name_allowed("vthunder+", "vthunder@gmail.com", "browserid.me")); // empty after '+'
        // Primary / native-domain owner (email domain == IdP): bare OR sub-addressed both allowed.
        assert!(agent_name_allowed("claude", "dan@sandmill.org", "sandmill.org"));
        assert!(agent_name_allowed("dan+claude", "dan@sandmill.org", "sandmill.org"));
        assert!(!agent_name_allowed("", "dan@sandmill.org", "sandmill.org"));
    }
}
