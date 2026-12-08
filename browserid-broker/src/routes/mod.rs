//! HTTP routes for the broker

mod account;
mod auth;
pub use auth::{set_trusted_proxies, DEFAULT_TRUSTED_PROXIES};
pub use rate_limit::LIMIT as RATE_LIMIT;
pub use rate_limit::{enable_relaxed_for_tests, RELAXED_FACTOR, RELAXED_RATE_LIMITS_ENV};
mod code_guard;
mod device;
mod email;
mod fedcm;
mod guestbook;
mod handle_claim;
mod holders;
mod hosted_idp;
mod oidc;
mod primary;
mod registry_login;
mod rate_limit;
pub(crate) mod session;
mod signin_code;
mod status;
mod test;
mod well_known;

use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use tower_cookies::CookieManagerLayer;
use tower_http::cors::CorsLayer;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::set_header::SetResponseHeaderLayer;

use crate::email::EmailSender;
use crate::state::AppState;
use crate::store::{SessionStore, UserStore};

/// Create the router with all routes
pub fn create_router<U, S, E>(state: Arc<AppState<U, S, E>>) -> Router
where
    U: UserStore + 'static,
    S: SessionStore + 'static,
    E: EmailSender + 'static,
{
    create_router_with_static_path(state, "static")
}

/// Create the router with a custom static file path
pub fn create_router_with_static_path<U, S, E>(
    state: Arc<AppState<U, S, E>>,
    static_path: &str,
) -> Router
where
    U: UserStore + 'static,
    S: SessionStore + 'static,
    E: EmailSender + 'static,
{
    // The registrar component (1pnf): provisioning-cert registry,
    // endorsement signing, warrant consent flow + registry, status list.
    // The broker is IdP + registrar in one process; a federated IdP
    // self-hosts this same component (or points at a managed one).
    // Foreign-IdP key discovery for external warrant requests (§6.6):
    // DNSSEC-rooted, unless a test injected its own resolver. If the DNS
    // stack can't initialize, external requests are refused (None) but
    // everything else runs.
    let issuer_resolver = state.issuer_resolver_override.clone().or_else(|| {
        match crate::fallback_fetcher::FallbackFetcher::new(state.domain.clone()) {
            Ok(f) => Some(Arc::new(crate::registrar_glue::BrokerIssuerResolver {
                fetcher: Arc::new(f),
            }) as Arc<dyn browserid_registrar::IssuerKeyResolver>),
            Err(e) => {
                tracing::warn!("issuer resolver unavailable (external warrant requests off): {e}");
                None
            }
        }
    });
    let registrar_state = Arc::new(
        browserid_registrar::RegistrarState {
            domain: state.domain.clone(),
            keypair: state.keypair.clone(),
            issuer_keys: state.issuer_keys.clone(),
            enabled: state.agent_provisioning_enabled,
            store: Arc::new(crate::registrar_glue::BrokerRegistrarStore {
                user_store: state.user_store.clone(),
                session_store: state.session_store.clone(),
            }),
            host: Arc::new(crate::registrar_glue::BrokerRegistrarHost {
                user_store: state.user_store.clone(),
                session_store: state.session_store.clone(),
                domain: state.domain.clone(),
                idp_host: state.idp_host.clone(),
                max_agent_identities: state.max_agent_identities_per_user,
                bridge_grant: {
                    let app = state.clone();
                    Arc::new(move |user_id, email| app.take_bridge_grant(user_id, email))
                },
            }),
            issuer_resolver,
            // Audience-proof fetching for record requests (spec §7.5): the
            // SSRF guard is enforced in production; relaxed only on
            // localhost dev/tests, mirroring the status-fetch rule.
            proof_fetcher: Some(Arc::new(crate::proof_fetch::BrokerProofFetcher {
                allow_private: !session::cookie_secure(&state.domain),
            })),
            // Raised only under the e2e's test-only switch (rate_limit docs).
            record_request_limiter: if rate_limit::relaxed_for_tests() {
                browserid_registrar::consent::RecordRequestLimiter::with_max(
                    browserid_registrar::consent::RecordRequestLimiter::MAX_PER_WINDOW * RELAXED_FACTOR as usize,
                )
            } else {
                Default::default()
            },
            // Registry API token lane (registry-api-v1 §3): full core §6
            // verification + fail-closed status checks, via the same stack
            // as the cookie sibling auth_with_presentation.
            presentation_verifier: Some(Arc::new(
                crate::registrar_glue::BrokerPresentationVerifier { state: state.clone() },
            )),
            api_replay: Default::default(),
            // The login page (registry-api-v1 §4.2 `login_page`): the
            // account password.
            login_page_url: Some(format!(
                "{}/registry-login",
                browserid_registrar::consent::public_origin(&state.domain)
            )),
        },
    );
    let _ = state.registrar.set(registrar_state.clone());
    let registrar = browserid_registrar::router(registrar_state)
        // Registry API abuse controls (registry-api-v1 §3; audit 2026-11
        // D8/W5-9): per-source and per-account buckets on /api/v1, answered
        // before the handler and so before any network fetch.
        .layer(axum::middleware::from_fn(rate_limit::api_v1));

    // Cross-origin surfaces (audit L9): CORS is granted per surface, never
    // globally — /wsapi/* and the registrar answer same-origin (and
    // server-to-server) callers only, so an attacker page can no longer read
    // enumeration-adjacent endpoints cross-origin.
    //
    // FedCM keeps the Origin MIRROR: `Access-Control-Allow-Origin: *` is
    // rejected by the browser for its credentialed fetches, so the mirrored
    // exact origin is what makes /fedcm/assertion readable. /fedcm/reset is
    // include.js's fire-and-forget logout ping from RP origins.
    let fedcm_routes = Router::new()
        .route("/.well-known/web-identity", get(fedcm::web_identity))
        .route("/fedcm/config.json", get(fedcm::config))
        .route("/fedcm/accounts", get(fedcm::accounts))
        .route("/fedcm/assertion", post(fedcm::assertion))
        .route("/fedcm/reset", post(fedcm::reset))
        .layer(
            CorsLayer::new()
                .allow_origin(tower_http::cors::AllowOrigin::mirror_request())
                .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
                .allow_headers([header::CONTENT_TYPE, header::ACCEPT]),
        );
    // Public, non-credentialed cross-origin reads: the support document, the
    // page-side status poll (include.js on RP origins), and /common/js —
    // sbo-wasm is imported as an ES module from RP pages (mingo), which
    // requires CORS on the module + .wasm fetches.
    let public_cors_routes = Router::new()
        .route("/.well-known/browserid", get(well_known::get_support_document))
        // Unauthenticated and it fetches: same per-IP limit as the
        // verification API (audit 2026-11 W5-5).
        .route(
            "/status/proxy",
            get(status::status_proxy).layer(axum::middleware::from_fn(rate_limit::verification_api)),
        )
        // The marketing origin's home-page wall reads the guestbook feed
        // cross-origin (credentials: omit).
        .route("/guestbook/feed", get(guestbook::feed))
        // The OpenAPI description of this origin's public API — public
        // documentation, CORS-open so agent tooling can fetch it anywhere.
        // The marketing origin serves an identical copy (a test keeps the
        // two files in sync).
        .route("/openapi.json", get(openapi_spec))
        .nest_service("/common/js", ServeDir::new(format!("{}/common/js", static_path)))
        .nest_service("/common/css", ServeDir::new(format!("{}/common/css", static_path)))
        .layer(
            CorsLayer::new()
                .allow_origin(tower_http::cors::Any)
                .allow_methods([Method::GET, Method::OPTIONS])
                .allow_headers([header::CONTENT_TYPE, header::ACCEPT]),
        );

    // The hosted-primary IdP's tenant surface lives on a DIFFERENT origin
    // (idp.<broker-domain>): a login dialog — ours on the broker origin, or
    // any foreign broker's — calls the headless access-cert mint cross-origin
    // with credentials omitted (auth is the signed device-cert + access-
    // request payload). It must answer CORS or every tenant-identity sign-in
    // dies with "Failed to fetch" (the L9 rescope regression, 2026-08-25).
    // The rest of /idp/* is same-origin from the device-authorize page and
    // stays closed.
    let idp_cors_routes = Router::new()
        .route("/idp/access_cert", post(hosted_idp::idp_access_cert))
        .layer(
            CorsLayer::new()
                .allow_origin(tower_http::cors::Any)
                .allow_methods([Method::POST, Method::OPTIONS])
                .allow_headers([header::CONTENT_TYPE, header::ACCEPT]),
        );

    // The stable server-to-server verification API (spec §6), declared v1 in
    // /openapi.json. Every response carries `API-Version: 1` so integrators can
    // pin the surface they coded against; the deprecation policy (Deprecation +
    // Sunset headers, ≥90 days) is published in the spec's info.description.
    let verification_api_routes = Router::new()
        // /verify is the hosted-verifier route (spec §6.1). Its former name
        // /verify-access was retired 2026-08-26 (bean 992k) after every
        // consumer moved — the retirement is pinned in agent_surface_test.
        .route("/verify", post(device::verify_access))
        // Two-object record validation (operation A, spec §6.4) — the hosted
        // admission-side check beside /verify; no caller auth.
        .route("/validate-record", post(device::validate_record))
        // Status-list distribution (watch() v2, bean 6u70): the RP-backend
        // re-check. (Its page-side sibling /status/proxy lives on the
        // cross-origin router above.)
        .route("/status/check", post(status::status_check))
        // Per-IP rate limiting with RateLimit-* headers on every response and
        // a structured JSON 429 (+ Retry-After) over the limit.
        .layer(axum::middleware::from_fn(rate_limit::verification_api))
        // Outermost, so API-Version also lands on rate-limited 429s.
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("api-version"),
            HeaderValue::from_static("1"),
        ));

    let mut app = Router::new()
        .merge(fedcm_routes)
        .merge(public_cors_routes)
        .merge(idp_cors_routes)
        .merge(verification_api_routes)
        .route("/wsapi/session_context", get(session::get_session_context))
        .route("/wsapi/session_admit", post(session::session_admit))
        // Admin seed provisioning (ADMIN_TOKEN-gated; for @mingo.place demo accounts)
        .route("/admin/create_account", post(account::admin_create_account))
        // Operator-only code peek (X-Admin-Token) — testing escape hatch when
        // email delivery is flaky; not the public /wsapi/test route.
        .route("/admin/pending_code", get(account::admin_pending_code))
        .route("/wsapi/authenticate_user", post(auth::authenticate_user))
        // The registry login page's backend (registry-api-v1 §4.2).
        .route("/wsapi/registry_login", post(registry_login::mint))
        .route("/wsapi/registry_login_hints", post(registry_login::hints))
        .route("/wsapi/recovery_proofs", post(signin_code::recovery_proofs))
        .route("/wsapi/registry_login_proofs", post(registry_login::proofs))
        // Primary-IdP session join (device model): a presentation for the
        // broker's own audience links the identity into an account so the
        // chooser remembers it.
        .route("/wsapi/auth_with_presentation", post(primary::auth_with_presentation))
        .route("/wsapi/logout", post(auth::logout))
        .route("/wsapi/update_password", post(auth::update_password))
        // First-password set for a signed-in passwordless account — the
        // in-session shortcut that avoids a second mailed code (iudv).
        .route("/wsapi/set_password", post(auth::set_password))
        .route("/wsapi/list_emails", get(email::list_emails))
        .route("/wsapi/stage_email", post(email::stage_email))
        // OIDC claim ceremony (browserid-ng-qer8): both legs are top-level
        // navigations, not wsapi XHR calls.
        .route("/oidc/claim", get(oidc::oidc_claim))
        .route("/oidc/callback", get(oidc::oidc_callback))
        .route(
            "/wsapi/complete_handle_claim",
            post(handle_claim::complete_handle_claim),
        )
        .route("/wsapi/complete_email_addition", post(email::complete_email_addition))
        .route("/wsapi/remove_email", post(email::remove_email))
        .route("/wsapi/address_info", get(email::address_info))
        .route("/wsapi/set_parent", post(email::set_parent))
        .route("/wsapi/set_public_name", post(email::set_public_name))
        .route("/wsapi/parent_of", get(email::parent_of))
        // Device-cert model (DC Phases 2/6) — additive alongside the legacy routes.
        .route("/device/issue", post(device::device_issue))
        .route("/access/mint", post(device::access_mint))
        .route("/wsapi/issuer_revoke_url", get(device::issuer_revoke_url))
        .route("/wsapi/browser_holder", get(device::browser_holder))
        .route("/wsapi/record_device_cert", post(primary::record_device_cert))
        .route("/wsapi/account_cancel", post(account::account_cancel))
        // Unified sign-in code (dw35/8gqm): the ONLY cold code-mailing lane —
        // creates the account or resets its password, decided server-side
        // after the mailbox proof. The persona-era stage_user / stage_reset /
        // *_status lanes were deleted with it (M7: each was an unauthenticated
        // account-enumeration oracle, and all their consumers moved here).
        .route("/wsapi/stage_signin_code", post(signin_code::stage_signin_code))
        .route("/wsapi/complete_signin_code", post(signin_code::complete_signin_code))
        // A mailed code as proof of a plain mailbox, no password chosen
        // (bean zjyw): the cold dialog's first step for such an address.
        .route("/wsapi/stage_mailbox_code", post(signin_code::stage_mailbox_code))
        .route("/wsapi/complete_mailbox_code", post(signin_code::complete_mailbox_code))
        .route("/wsapi/mailbox_transfer", post(signin_code::mailbox_transfer))
        .route("/wsapi/mailbox_admit", post(signin_code::mailbox_admit))
        .route("/wsapi/mailbox_reset", post(signin_code::mailbox_reset))
        // The agent guestbook demo (a public RP only agents can sign).
        .route("/guestbook", get(guestbook::page).post(guestbook::sign))
        .route("/public-name", get(guestbook::public_name))
        // Fallback-IdP ceremony page (fallback-idp-api-v1 §3, beans d0xb +
        // 2jfh): the standard device-authorization contract over the
        // broker-session backend — issuance itself goes through the one
        // /device/issue core. Replaces the retired /auth/send + /auth/verify
        // + /auth/device_cert cookie lane (exact-only variant, 7ww7).
        .route_service(
            "/device-authorize",
            ServeFile::new(format!("{}/device-authorize.html", static_path)),
        )
        // Hosted-primary IdP surface (bean g5qt): the §7 pages + APIs a
        // TENANT domain delegates to. Reached only via discovery + host=;
        // the dialog is untouched.
        .route("/idp/login", post(hosted_idp::idp_login))
        .route("/idp/whoami", get(hosted_idp::idp_whoami))
        .route("/idp/password", post(hosted_idp::idp_password))
        .route("/idp/device_cert", post(hosted_idp::idp_device_cert))
        .route_service(
            "/idp/device-authorize",
            ServeFile::new(format!("{}/idp/device-authorize.html", static_path)),
        )
        .route("/status/:domain", get(hosted_idp::tenant_status_list))
        // Tenant onboarding + roster admin (broker session + CSRF).
        .route("/wsapi/tenant/create", post(hosted_idp::tenant_create))
        .route("/wsapi/tenant/list", get(hosted_idp::tenant_list))
        .route("/wsapi/tenant/check", post(hosted_idp::tenant_check))
        .route("/wsapi/tenant/roster", get(hosted_idp::roster_list).post(hosted_idp::roster_create))
        .route("/wsapi/tenant/roster/state", post(hosted_idp::roster_state))
        .route("/wsapi/tenant/roster/password", post(hosted_idp::roster_password))
        .route("/wsapi/tenant/admins", post(hosted_idp::tenant_admin_add))
        .route("/wsapi/tenant/admins/remove", post(hosted_idp::tenant_admin_remove))
        .route("/wsapi/tenant/revoke_all", post(hosted_idp::tenant_revoke_all))
        .route("/wsapi/tenant/delete", post(hosted_idp::tenant_delete))
        .route(
            "/wsapi/tenant/management",
            get(hosted_idp::tenant_management_get).post(hosted_idp::tenant_management_set),
        )
        .route_service("/domains", ServeFile::new(format!("{}/domains.html", static_path)))
        .route_service("/domains/:domain", ServeFile::new(format!("{}/domains.html", static_path)))
        // Compatibility routes for include.js
        .route("/sign_in", get(sign_in_return))
        .nest_service("/relay", ServeDir::new(format!("{}/relay", static_path)))
        .route_service("/include.js", ServeFile::new(format!("{}/include.js", static_path)))
        // SBO signer popup (first-party broker window for cross-site typed signing)
        .route_service("/sign", ServeFile::new(format!("{}/sign.html", static_path)))
        // Old agent-key management URL — the UI moved to /account long ago;
        // keep the redirect for printed links.
        .route("/agents", get(|| async { axum::response::Redirect::permanent("/account") }))
        // Warrant consent surface (spec §6.3) — approve/deny agent requests.
        // The {code} deep link and the bare list are the same page.
        .route_service("/consent", ServeFile::new(format!("{}/consent.html", static_path)))
        // axum 0.7 param syntax (`:code`, not 0.8's `{code}`) — the code is
        // read client-side from the path; the route just serves the page.
        .route_service("/consent/:code", ServeFile::new(format!("{}/consent.html", static_path)))
        // Broker account utilities (sign out / clear cached certs / agent keys),
        // moved off the root when the marketing landing page took `/`.
        .route_service("/account", ServeFile::new(format!("{}/account.html", static_path)))
        .route_service("/registry-login", ServeFile::new(format!("{}/registry-login.html", static_path)))
        // Standalone authorization page: the agent provisioning/consent flow
        // (/authorize?code=…), moved off the /account dashboard. Old printed
        // /account?provision=… links still work — account.html redirects.
        .route_service("/authorize", ServeFile::new(format!("{}/authorize.html", static_path)))
        // Root: with the origin split deployed (MARKETING_URL set), redirect to
        // the marketing site. Without it (local dev) there is no landing page —
        // the auth origin's own front door is the account dashboard.
        .route("/", get({
            move |State(state): State<Arc<AppState<U, S, E>>>| {
                async move {
                    if let Some(url) = &state.marketing_url {
                        return axum::response::Redirect::permanent(url).into_response();
                    }
                    axum::response::Redirect::temporary("/account").into_response()
                }
            }
        }))
        // The agent-facing index lives on the marketing origin (single
        // source of truth); this origin redirects so browserid.me/llms.txt
        // always resolves. Without an origin split (local dev) there is no
        // marketing site — answer with the agent-friendly 404 instead.
        .route("/llms.txt", get(llms_txt))
        // Crawler discovery files probed on the apex (Is Agentic round 3):
        // both live on the marketing origin; redirect like /llms.txt.
        .route("/sitemap.xml", get(sitemap_xml))
        .route("/robots.txt", get(robots_txt))
        // The dialog's complete surface, served file-by-file. Deliberately NOT
        // a ServeDir of the static root: that exposed every static file
        // (including dev/demo pages) under /dialog/* in production.
        .route_service("/dialog/dialog.html", ServeFile::new(format!("{}/dialog.html", static_path)))
        .route_service("/dialog/dialog.css", ServeFile::new(format!("{}/dialog.css", static_path)))
        .route_service("/dialog/dialog.js", ServeFile::new(format!("{}/dialog.js", static_path)))
        .route_service("/dialog/winchan.js", ServeFile::new(format!("{}/winchan.js", static_path)))
        // Unmatched paths: a 404 an agent can recover from — structured JSON
        // for API-shaped requests, a short markdown site map for the rest —
        // never an empty body.
        .fallback(not_found);

    // Test-only helper routes (raw verification codes, mock-IdP controls). They
    // are an account-takeover primitive — anyone could read a victim's reset
    // code — so they mount ONLY when explicitly enabled for dev/test, NEVER in
    // production (guarded by AppState::test_endpoints_enabled).
    if state.test_endpoints_enabled {
        app = app
            .route("/wsapi/test/pending_verification", get(test::get_pending_verification))
            .route("/wsapi/test/set_mock_primary_idp", post(test::set_mock_primary_idp))
            .route("/wsapi/test/set_verified_at", post(test::set_verified_at))
            .route("/wsapi/test/clear_mock_primary_idps", post(test::clear_mock_primary_idps))
            .route("/wsapi/test/remove_mock_primary_idp", post(test::remove_mock_primary_idp))
            // Dev/demo pages: demo RPs and test harnesses do not belong on the
            // production broker origin — they mount only alongside the test
            // endpoints, at the same paths the e2e scripts already use.
            .route_service("/broker-demo", ServeFile::new(format!("{}/broker-demo.html", static_path)))
            .route_service("/dialog/test.html", ServeFile::new(format!("{}/test.html", static_path)))
            .route_service("/dialog/sbo-smoke-test.html", ServeFile::new(format!("{}/sbo-smoke-test.html", static_path)));
    }

    app.with_state(state)
        // Registrar routes join here (already stateful); the shared layers
        // below — frame denial, cookies, CORS, cache-control — cover both.
        .merge(registrar)
        .layer(CookieManagerLayer::new())
        // Always revalidate served assets (HTML/JS/wasm). The broker ships
        // security-critical agent code (login + typed signing); stale cached
        // JS must never silently run. `no-cache` still permits 304s via
        // etag/last-modified, so it's cheap — just never blindly fresh.
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-cache"),
        ))
        // Security headers (CSP, anti-clickjacking) + the FedCM Set-Login status.
        // Applied LAST so it's the OUTERMOST layer: on the response it runs after
        // CookieManagerLayer has written Set-Cookie, so it can read whether the
        // session cookie was just set/cleared to derive the login status. It also
        // denies framing everywhere except the surfaces RPs legitimately embed
        // (the winchan relay); the consent page especially
        // must never render in an iframe (its one-click Approve signs a warrant).
        .layer(axum::middleware::from_fn(security_headers))
        // Outermost of all: the client address every throttle keys on, from
        // the trusted proxy hop (or the peer address), never a client header.
        .layer(axum::middleware::from_fn(auth::resolve_client_ip))
}

/// sha256 hashes of the *inline* `<script>` blocks on the auth-origin pages, so
/// the strict policy can keep `script-src 'self'` (no `'unsafe-inline'`). All
/// other auth-cluster pages load only external same-origin scripts. These are
/// verified against the real files by `csp_tests::inline_script_hashes_match` —
/// if you edit one of those inline scripts, that test fails and prints the new
/// hash to paste here.
const INLINE_SCRIPT_HASHES: &[&str] = &[
    "'sha256-dJ1mZHgcyJGTgkMS6tQ+zxe5AtKXHXIuYwXrE0ZqTRU='", // account.html
    "'sha256-5CCVBhp/LfP2F26F0+iFjZovf18lF5afSyHesL+TecE='", // authorize.html
    "'sha256-h25MGhkEN30ABb7t8BOZJF5F4mKlv2vDvTPI7jfEsrA='", // consent.html
    "'sha256-BsrrX7K7ju9+1BRkiBPUrOiGM3NRGzylCP/gwg5h22Y='", // /sign_in (SIGN_IN_HTML)
];

/// Build the strict CSP. `wasm-unsafe-eval` is required by the WASM signer
/// (`common/js/sbo-wasm`); there is no `eval`/`new Function` anywhere, so plain
/// `unsafe-eval` is not needed. `frame-src http(s):` lets the dialog embed a
/// primary IdP's provisioning page at *any* web origin (https in production,
/// http for localhost/dev IdPs) — the mediator can't enumerate IdP origins
/// ahead of time; it still blocks non-web schemes (data:/blob:) an injected
/// script might abuse. `frame-ancestors 'none'` is added for non-embeddable
/// pages (everything but the surfaces RPs/mediator legitimately iframe).
fn build_strict_csp(frame_ancestors_none: bool, connect_any_web: bool) -> String {
    // The login dialog is the one page that must CONNECT cross-origin: it
    // POSTs to a primary IdP's headless access-cert mint (discovered at
    // runtime — origins can't be enumerated ahead of time). Everywhere else
    // keeps connect-src 'self' so an injected script cannot exfiltrate.
    let connect = if connect_any_web { "'self' https: http:" } else { "'self'" };
    let mut csp = format!(
        "default-src 'self'; base-uri 'self'; object-src 'none'; \
         script-src 'self' 'wasm-unsafe-eval' {}; \
         style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; \
         connect-src {connect}; frame-src 'self' https: http:; form-action 'self'",
        INLINE_SCRIPT_HASHES.join(" ")
    );
    if frame_ancestors_none {
        csp.push_str("; frame-ancestors 'none'");
    }
    csp
}

static CSP_STRICT_SELF_FRAMED: std::sync::LazyLock<HeaderValue> = std::sync::LazyLock::new(|| {
    HeaderValue::from_str(&format!("{}; frame-ancestors 'self'", build_strict_csp(false, false)))
        .expect("valid CSP header")
});

static CSP_STRICT: std::sync::LazyLock<HeaderValue> = std::sync::LazyLock::new(|| {
    HeaderValue::from_str(&build_strict_csp(true, false)).expect("valid CSP header")
});
static CSP_STRICT_EMBEDDABLE: std::sync::LazyLock<HeaderValue> = std::sync::LazyLock::new(|| {
    HeaderValue::from_str(&build_strict_csp(false, false)).expect("valid CSP header")
});
static CSP_DIALOG: std::sync::LazyLock<HeaderValue> = std::sync::LazyLock::new(|| {
    HeaderValue::from_str(&build_strict_csp(true, true)).expect("valid CSP header")
});

enum CspTier {
    /// Demo / marketing / dev pages: unhashed inline scripts, but no keystore,
    /// session, or wsapi — not security-critical. Keep the old permissive policy.
    Loose,
    /// The auth cluster (dialog, account, consent, agents, auth, sign, wsapi, …):
    /// strict CSP + framing denied.
    Strict,
    /// Surfaces RPs / the mediator dialog legitimately embed cross-origin: strict
    /// CSP, but framing must be *allowed*, so no frame-ancestors/X-Frame-Options.
    StrictEmbeddable,
    /// The login dialog: strict, framing denied, but connect-src open to any
    /// web origin (it POSTs to primary IdPs' mint APIs discovered at runtime).
    Dialog,
    /// The agent approval card (/authorize) and the sign-in page
    /// (/device-authorize): strict, framed ONLY by this
    /// origin — the dialog embeds it for `request("provision")` (present
    /// lane, spec §7.3); every other framer is refused.
    StrictSelfFramed,
}

fn csp_tier(path: &str) -> CspTier {
    // The login dialog AND the SBO signer popup both POST cross-origin to a
    // primary IdP's headless mint, so both need connect-src open to any web
    // origin (Dialog tier). Both are popups → framing still denied.
    if path.starts_with("/dialog/") || path == "/sign" {
        return CspTier::Dialog;
    }
    // The sign-in page is framed by this origin's own wallet, the dialog
    // (bean wmcl), as the approval card is.
    if path == "/authorize" || path == "/device-authorize" {
        return CspTier::StrictSelfFramed;
    }
    // The winchan relay is framed cross-origin by the RP page during a dialog
    // popup handshake — the one surface that still legitimately embeds.
    if path.starts_with("/relay") {
        return CspTier::StrictEmbeddable;
    }
    // Demo / marketing / dev pages carry unhashed inline scripts (and demo.html
    // uses inline handlers). They hold nothing sensitive, so keep them loose
    // rather than hash every one. `/` 308-redirects to the marketing site in
    // production; served locally it is index.html.
    let loose = path == "/"
        || path == "/broker-demo"
        || path == "/fallback-demo"
        || path.ends_with("/index.html")
        || path.ends_with("/broker-demo.html")
        || path.ends_with("/fallback-demo.html")
        || path.ends_with("/demo.html")
        || path.ends_with("/sbo-smoke-test.html");
    if loose {
        CspTier::Loose
    } else {
        CspTier::Strict
    }
}

/// Security headers: a Content-Security-Policy (script/style/connect/frame/…)
/// plus anti-clickjacking. The auth cluster gets a strict `script-src 'self'`
/// (+ inline-script hashes + wasm) so an injected script can neither run nor
/// exfiltrate; embeddable iframes get the same policy minus framing denial;
/// demo/marketing pages keep the permissive frame-ancestors-only policy.
async fn security_headers(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let tier = csp_tier(req.uri().path());
    // Whether the *request* already carried a browserid.me session (for the
    // FedCM Login Status header below — see after the handler runs).
    let req_has_session = req
        .headers()
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .map(|c| cookie_present(c, "browserid_session"))
        .unwrap_or(false);

    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    match tier {
        CspTier::Loose => {
            headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
            headers.insert(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("frame-ancestors 'none'"),
            );
        }
        CspTier::Strict => {
            headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
            headers.insert(header::CONTENT_SECURITY_POLICY, CSP_STRICT.clone());
        }
        CspTier::StrictEmbeddable => {
            headers.insert(header::CONTENT_SECURITY_POLICY, CSP_STRICT_EMBEDDABLE.clone());
        }
        CspTier::Dialog => {
            headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
            headers.insert(header::CONTENT_SECURITY_POLICY, CSP_DIALOG.clone());
        }
        CspTier::StrictSelfFramed => {
            headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("SAMEORIGIN"));
            headers.insert(header::CONTENT_SECURITY_POLICY, CSP_STRICT_SELF_FRAMED.clone());
        }
    }

    // FedCM Login Status API (browserid-ng-mhyp). FedCM caches the IdP's
    // login status; once it records "logged-out" (e.g. from an early
    // /fedcm/accounts 401), it rejects future calls with "not signed in"
    // WITHOUT re-querying — only Set-Login un-sticks it. We derive the status
    // from what just happened: this response setting the session cookie =
    // logged-in, clearing it = logged-out, otherwise fall back to whether the
    // request was already authenticated. So any authenticated page load (e.g.
    // /account) re-asserts logged-in, and logout asserts logged-out.
    let status = login_status(resp.headers(), req_has_session);
    if let Some(v) = status {
        resp.headers_mut()
            .insert(HeaderName::from_static("set-login"), HeaderValue::from_static(v));
    }
    resp
}

/// True if `cookie_header` sets `name` to a non-empty value.
fn cookie_present(cookie_header: &str, name: &str) -> bool {
    cookie_header.split(';').any(|kv| {
        kv.trim()
            .strip_prefix(name)
            .and_then(|r| r.strip_prefix('='))
            .map(|v| !v.is_empty())
            .unwrap_or(false)
    })
}

/// Derive the FedCM Login Status from the response's Set-Cookie(s) — setting
/// `browserid_session` to a real value = "logged-in", clearing it (empty /
/// Max-Age=0) = "logged-out" — else fall back to whether the request was
/// authenticated.
fn login_status(resp_headers: &axum::http::HeaderMap, req_has_session: bool) -> Option<&'static str> {
    for sc in resp_headers.get_all(header::SET_COOKIE) {
        if let Ok(s) = sc.to_str() {
            if let Some(rest) = s.strip_prefix("browserid_session=") {
                let clearing = rest.starts_with(';') || s.contains("Max-Age=0");
                return Some(if clearing { "logged-out" } else { "logged-in" });
            }
        }
    }
    if req_has_session {
        Some("logged-in")
    } else {
        None
    }
}

/// `GET /openapi.json` — the broker's public API, described. Compiled in from
/// `openapi.json` at the crate root.
async fn openapi_spec() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, HeaderValue::from_static("application/json"))],
        include_str!("../../openapi.json"),
    )
}

/// Redirect a crawler/agent discovery file to the marketing origin's copy
/// (single source of truth). Without an origin split (local dev) there is no
/// marketing site — answer with the agent-friendly 404 instead.
fn marketing_file_redirect<U, S, E>(state: &AppState<U, S, E>, path: &'static str) -> Response
where
    U: UserStore,
    S: SessionStore,
    E: EmailSender,
{
    if let Some(url) = &state.marketing_url {
        return axum::response::Redirect::permanent(&format!("{url}{path}")).into_response();
    }
    not_found_markdown(path)
}

/// `GET /llms.txt` — redirect to the marketing origin's copy (see the route
/// comment).
async fn llms_txt<U, S, E>(State(state): State<Arc<AppState<U, S, E>>>) -> Response
where
    U: UserStore,
    S: SessionStore,
    E: EmailSender,
{
    marketing_file_redirect(&state, "/llms.txt")
}

/// `GET /sitemap.xml` — crawlers and audits probe the apex for it; the real
/// sitemap lives on the marketing origin.
async fn sitemap_xml<U, S, E>(State(state): State<Arc<AppState<U, S, E>>>) -> Response
where
    U: UserStore,
    S: SessionStore,
    E: EmailSender,
{
    marketing_file_redirect(&state, "/sitemap.xml")
}

/// `GET /robots.txt` — same story as /sitemap.xml (crawlers follow robots.txt
/// redirects and apply the target's rules to this origin).
async fn robots_txt<U, S, E>(State(state): State<Arc<AppState<U, S, E>>>) -> Response
where
    U: UserStore,
    S: SessionStore,
    E: EmailSender,
{
    marketing_file_redirect(&state, "/robots.txt")
}

/// Fallback for unmatched paths. Agents recover from a 404 only if it says
/// where to look next: API-shaped requests (path prefix or Accept) get a
/// structured JSON error, everything else a short markdown site map. A
/// browser asking for text/html gets a minimal HTML rendering of the same.
async fn not_found<U, S, E>(
    State(_state): State<Arc<AppState<U, S, E>>>,
    uri: axum::http::Uri,
    headers: axum::http::HeaderMap,
) -> Response
where
    U: UserStore,
    S: SessionStore,
    E: EmailSender,
{
    let path = uri.path();
    let accept =
        headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()).unwrap_or("");
    let api_shaped = path.starts_with("/wsapi/")
        || path.starts_with("/api/")
        || path.starts_with("/fedcm/")
        || path.starts_with("/idp/")
        || accept.contains("application/json");
    if api_shaped {
        let body = serde_json::json!({
            "error": {
                "code": "not_found",
                "message": format!("No endpoint at {} on this origin.", safe_path(path)),
                "hint": "The public API is described at /openapi.json; the agent-facing index is https://www.browserid.me/llms.txt.",
                "docs": "https://browserid.me/openapi.json",
            }
        });
        return (StatusCode::NOT_FOUND, axum::Json(body)).into_response();
    }
    // Humans in a browser get links they can click; the path is NOT reflected
    // here (static body — nothing attacker-controlled in the HTML).
    if accept.contains("text/html") {
        return (
            StatusCode::NOT_FOUND,
            [(header::VARY, HeaderValue::from_static("Accept"))],
            Html(NOT_FOUND_HTML),
        )
            .into_response();
    }
    not_found_markdown(path)
}

/// The markdown 404 body: a real 404 status plus a short site map so an agent
/// can recover (llms.txt, OpenAPI, account, well-known).
fn not_found_markdown(path: &str) -> Response {
    let body = format!(
        "# 404 — nothing at {}\n\n\
         This is the BrowserID auth/issuer origin (browserid.me). Where to look:\n\n\
         - https://www.browserid.me/llms.txt — the agent-facing index of everything BrowserID\n\
         - /openapi.json — OpenAPI spec of this origin's public API\n\
         - /account — sign in, manage identities, revoke agent grants\n\
         - /.well-known/browserid — protocol support document\n\
         - https://www.browserid.me/ — what BrowserID is (docs, demos, developer guides)\n\
         - https://github.com/vthunder/browserid-ng — source and docs\n",
        safe_path(path)
    );
    (
        StatusCode::NOT_FOUND,
        [
            (header::CONTENT_TYPE, HeaderValue::from_static("text/markdown; charset=utf-8")),
            (header::VARY, HeaderValue::from_static("Accept")),
        ],
        body,
    )
        .into_response()
}

/// Bound the reflected path (it's caller-controlled): raw URI paths carry no
/// whitespace or control bytes, so length is the only thing left to cap.
fn safe_path(path: &str) -> &str {
    &path[..path.len().min(200)]
}

const NOT_FOUND_HTML: &str = r#"<!DOCTYPE html>
<html><head><title>404 — browserid.me</title></head><body>
<h1>404 — no page here</h1>
<p>This is the BrowserID auth/issuer origin. Try:</p>
<ul>
<li><a href="/account">Your account</a> — sign in, manage identities, revoke agent grants</li>
<li><a href="https://www.browserid.me/">www.browserid.me</a> — what BrowserID is</li>
<li><a href="https://www.browserid.me/llms.txt">llms.txt</a> — the agent-facing index</li>
<li><a href="/openapi.json">openapi.json</a> — this origin's public API</li>
</ul>
</body></html>
"#;

/// `GET /sign_in` — the primary-IdP auth-return handler. After the IdP
/// authenticates the user it redirects this popup to `/sign_in#AUTH_RETURN`
/// (or `#AUTH_RETURN_CANCEL`). This page signals the opening dialog via
/// postMessage and closes, completing the primary provisioning flow. (Was a
/// blind redirect to the dialog, which dropped the completion signal.)
async fn sign_in_return() -> Html<&'static str> {
    Html(SIGN_IN_HTML)
}

/// The `/sign_in` page body. A const (not an inline literal) so the CSP
/// inline-script-hash test can read the exact bytes it hashes.
const SIGN_IN_HTML: &str = r#"<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Signing in…</title></head>
<body style="font:14px/1.5 system-ui,sans-serif;text-align:center;margin-top:40px;color:#555">
<p id="m">Completing sign-in…</p>
<script>
(function () {
  var hash = window.location.hash;
  var cancel = hash === '#AUTH_RETURN_CANCEL';
  var ok = hash === '#AUTH_RETURN';
  if ((ok || cancel) && window.opener) {
    try {
      window.opener.postMessage(
        { type: 'browserid_auth_complete', success: ok },
        window.location.origin
      );
    } catch (e) { /* opener gone */ }
    window.close();
  } else if (!ok && !cancel) {
    // Direct hit with no auth-return state — go to the dialog.
    window.location.replace('/dialog/dialog.html');
  } else {
    document.getElementById('m').textContent = 'You can close this window.';
  }
})();
</script>
</body></html>"#;

#[cfg(test)]
mod csp_tests {
    use super::{csp_tier, CspTier, INLINE_SCRIPT_HASHES, SIGN_IN_HTML};
    use base64::Engine;
    use sha2::{Digest, Sha256};

    /// Extract EVERY inline (non-`src`) `<script>` body from an HTML string
    /// (bean ya11: checking only the first would let a second inline script's
    /// hash drift out of INLINE_SCRIPT_HASHES and be silently blocked by the
    /// strict CSP in production).
    fn all_inline_scripts(html: &str) -> Vec<&str> {
        let mut out = Vec::new();
        let mut cursor = 0;
        while let Some(rel) = html[cursor..].find("<script") {
            let start = rel + cursor;
            let Some(gtr) = html[start..].find('>') else { break };
            let gt = gtr + start;
            let open_tag = &html[start..=gt];
            let content_start = gt + 1;
            let Some(endr) = html[content_start..].find("</script>") else { break };
            let end = endr + content_start;
            if !open_tag.contains("src=") {
                out.push(&html[content_start..end]);
            }
            cursor = end + "</script>".len();
        }
        out
    }

    fn hash_of(script: &str) -> String {
        let digest = Sha256::digest(script.as_bytes());
        format!(
            "'sha256-{}'",
            base64::engine::general_purpose::STANDARD.encode(digest)
        )
    }

    /// The CSP inline-script hashes must match the bytes actually served. If an
    /// inline script is edited, this fails and prints the hash to paste into
    /// INLINE_SCRIPT_HASHES — so the strict CSP can never silently break a page.
    #[test]
    fn inline_script_hashes_match() {
        let mut checked = 0;
        for file in [
            "static/account.html",
            "static/authorize.html",
            "static/consent.html",
        ] {
            let html = std::fs::read_to_string(file)
                .unwrap_or_else(|e| panic!("read {file}: {e}"));
            let scripts = all_inline_scripts(&html);
            assert!(!scripts.is_empty(), "no inline script in {file}");
            for script in scripts {
                let h = hash_of(script);
                assert!(
                    INLINE_SCRIPT_HASHES.contains(&h.as_str()),
                    "{file}: inline-script hash {h} not in INLINE_SCRIPT_HASHES — update the CSP"
                );
                checked += 1;
            }
        }
        // The /sign_in page (served from a Rust const).
        for script in all_inline_scripts(SIGN_IN_HTML) {
            let h = hash_of(script);
            assert!(
                INLINE_SCRIPT_HASHES.contains(&h.as_str()),
                "/sign_in: inline-script hash {h} not in INLINE_SCRIPT_HASHES — update the CSP"
            );
            checked += 1;
        }
        assert_eq!(checked, INLINE_SCRIPT_HASHES.len(), "unexpected number of inline scripts");
    }

    #[test]
    fn cookie_present_detects_nonempty() {
        assert!(super::cookie_present("browserid_session=abc; Path=/", "browserid_session"));
        assert!(super::cookie_present("a=1; browserid_session=abc", "browserid_session"));
        assert!(!super::cookie_present("browserid_session=; Path=/", "browserid_session"));
        assert!(!super::cookie_present("other=abc", "browserid_session"));
    }

    #[test]
    fn login_status_from_response() {
        use axum::http::{header::SET_COOKIE, HeaderMap, HeaderValue};
        // Setting the session cookie → logged-in.
        let mut h = HeaderMap::new();
        h.insert(SET_COOKIE, HeaderValue::from_static("browserid_session=xyz; Path=/; Max-Age=2592000"));
        assert_eq!(super::login_status(&h, false), Some("logged-in"));
        // Clearing it → logged-out.
        let mut h = HeaderMap::new();
        h.insert(SET_COOKIE, HeaderValue::from_static("browserid_session=; Path=/; Max-Age=0"));
        assert_eq!(super::login_status(&h, true), Some("logged-out"));
        // No session cookie change, but request was authenticated → logged-in.
        assert_eq!(super::login_status(&HeaderMap::new(), true), Some("logged-in"));
        // Anonymous → nothing.
        assert_eq!(super::login_status(&HeaderMap::new(), false), None);
    }

    #[test]
    fn csp_tiers_route_correctly() {
        assert!(matches!(csp_tier("/account"), CspTier::Strict));
        assert!(matches!(csp_tier("/authorize"), CspTier::StrictSelfFramed));
        assert!(matches!(csp_tier("/device-authorize"), CspTier::StrictSelfFramed));
        assert!(matches!(csp_tier("/idp/device-authorize"), CspTier::Strict));
        assert!(matches!(csp_tier("/consent"), CspTier::Strict));
        assert!(matches!(csp_tier("/dialog/dialog.html"), CspTier::Dialog));
        assert!(matches!(csp_tier("/sign"), CspTier::Dialog));
        assert!(matches!(csp_tier("/wsapi/session_context"), CspTier::Strict));
        assert!(matches!(csp_tier("/sign_in"), CspTier::Strict));
        assert!(matches!(csp_tier("/relay/index.html"), CspTier::StrictEmbeddable));
        assert!(matches!(csp_tier("/"), CspTier::Loose));
        assert!(matches!(csp_tier("/broker-demo"), CspTier::Loose));
    }
}
