//! BrowserID-NG Fallback Broker
//!
//! A fallback identity provider for domains that don't implement
//! native BrowserID support. Similar to Mozilla's login.persona.org.

use std::sync::Arc;

use anyhow::Result;
use tokio::net::TcpListener;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

use browserid_broker::{
    check_also_log_codes, choose_sender, load_or_generate_keypair, routes, AppState, Config, ConsoleEmailSender,
    EmailSender, MailAndLog, SenderChoice, SmtpConfig, SmtpEmailSender, SqliteStore, ALSO_LOG_CODES_ENV,
};

#[tokio::main]
async fn main() -> Result<()> {
    // Check if SMTP should be disabled (e.g., for testing)
    // This must be checked BEFORE loading .env to prevent .env from overriding
    let disable_smtp = std::env::var("DISABLE_SMTP").is_ok();

    // Load .env file if present (before reading any config)
    if let Err(e) = dotenvy::dotenv() {
        if !matches!(e, dotenvy::Error::Io(_)) {
            // Only warn if it's not a "file not found" error
            eprintln!("Warning: Failed to load .env file: {}", e);
        }
    }

    // Clear SMTP config if DISABLE_SMTP was set before .env loaded
    if disable_smtp {
        std::env::remove_var("SMTP_HOST");
    }

    // Initialize tracing
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "browserid_broker=debug,browserid_registrar=info,tower_http=debug".into()),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    // Load configuration
    let config = Config::from_env();
    tracing::info!(?config, "Loaded configuration");
    browserid_broker::email::check_offline_dns(&config.domain, browserid_dnssec::offline_for_tests())
        .map_err(|e| anyhow::anyhow!(e))?;
    // Test-only: raise every rate limit for the e2e harness (one source IP,
    // one long-lived broker). Refused on a non-loopback domain.
    if std::env::var(browserid_broker::routes::RELAXED_RATE_LIMITS_ENV).is_ok_and(|v| v == "1") {
        browserid_broker::routes::enable_relaxed_for_tests(&config.domain).map_err(|e| anyhow::anyhow!(e))?;
    }

    // How many fronting proxies append to X-Forwarded-For (default 1: dokku's
    // nginx). Every per-IP throttle keys on the hop they appended; `0` means
    // the broker is reached directly and the peer address is the client.
    let trusted_proxies: usize = match std::env::var("TRUSTED_PROXIES") {
        Ok(v) => v
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("TRUSTED_PROXIES must be a small non-negative integer, got {v:?}"))?,
        Err(_) => browserid_broker::routes::DEFAULT_TRUSTED_PROXIES,
    };
    browserid_broker::routes::set_trusted_proxies(trusted_proxies);
    tracing::info!(trusted_proxies, "Client addresses taken from the trusted X-Forwarded-For hop");

    // Load or generate keypair
    let keypair = load_or_generate_keypair(&config.key_file)?;
    tracing::info!(
        public_key = %keypair.public_key().to_typed(),
        "Loaded keypair"
    );

    // Open SQLite database
    let store = SqliteStore::open(&config.database_path)?;
    let store = Arc::new(store);
    tracing::info!(path = %config.database_path, "Opened database");

    // Create email sender: SMTP when configured; the console sender (which
    // prints codes into the log) only in dev, or when asked for explicitly
    // with EMAIL_SENDER=console. A production domain without SMTP refuses
    // to start (audit 2026-11 W7-12).
    let smtp_config = SmtpConfig::from_env();
    let email_sender_env = std::env::var("EMAIL_SENDER").ok();
    let choice = choose_sender(&config.domain, smtp_config.is_some(), email_sender_env.as_deref(), disable_smtp)
        .map_err(|e| anyhow::anyhow!(e))?;
    let also_log_codes = check_also_log_codes(&config.domain, std::env::var(ALSO_LOG_CODES_ENV).ok().as_deref())
        .map_err(|e| anyhow::anyhow!(e))?;
    let email_sender: Box<dyn EmailSender> = match (choice, smtp_config) {
        (SenderChoice::Smtp, Some(smtp_config)) => {
            tracing::info!("Using SMTP email sender");
            let smtp = SmtpEmailSender::new(smtp_config)
                .map_err(|e| anyhow::anyhow!("Failed to create SMTP sender: {}", e))?;
            if also_log_codes {
                tracing::warn!("Sign-in codes are mailed AND printed to stdout ({ALSO_LOG_CODES_ENV}; staging only)");
                Box::new(MailAndLog::new(smtp))
            } else {
                Box::new(smtp)
            }
        }
        _ => {
            tracing::warn!("Using console email sender: verification codes are printed to stdout (dev only)");
            Box::new(ConsoleEmailSender::new())
        }
    };

    // Create app state
    let mut state = AppState::new(
        keypair,
        config.domain.clone(),
        store.clone(),
        store.clone(),
        email_sender,
    );

    // Keys in rotation overlap (BROKER_PUBLISHED_KEYS: comma-separated typed
    // public keys, the next key or the previous one) and the contact address
    // for attester notices.
    let overlap = std::env::var("BROKER_PUBLISHED_KEYS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| browserid_core::PublicKey::parse(s).map_err(|e| anyhow::anyhow!("BROKER_PUBLISHED_KEYS: {e}")))
        .collect::<Result<Vec<_>, _>>()?;
    state.publish_issuer_keys(overlap).map_err(|e| anyhow::anyhow!("issuer keys: {e}"))?;
    state.contact = std::env::var("BROKER_CONTACT").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    tracing::info!(
        record = %browserid_core::DnsRecord::format(state.issuer_keys.keys(), None),
        "The _browserid TXT record for this issuer"
    );

    // Headless agent provisioning (l8lw): off unless explicitly enabled —
    // intended for the dedicated agent-IdP deployment (agents.browserid.me)
    state.agent_provisioning_enabled = std::env::var("AGENT_PROVISIONING")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    // The /wsapi/test/* helper routes (raw verification codes, mock IdP) are an
    // account-takeover primitive — only ever mount them for local/dev (no real
    // SMTP), NEVER in production.
    state.test_endpoints_enabled = disable_smtp;
    if state.test_endpoints_enabled {
        tracing::warn!("test endpoints (/wsapi/test/*) ENABLED — dev only, never production");
    }
    // Origin split: when a separate static marketing site is deployed, point the
    // public marketing routes (`/`, guestbook page) at it. Keystore/cookies/wsapi
    // stay on this (auth/issuer) origin only. Unset → broker serves them locally.
    state.marketing_url = std::env::var("MARKETING_URL")
        .ok()
        .map(|s| s.trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty());
    if let Some(url) = &state.marketing_url {
        tracing::info!(marketing_url = %url, "Origin split: marketing routes redirect to marketing site");
    }
    // Hosted-primary tenancy (bean g5qt). `IDP_HOST` is the host tenants name
    // in their DNSSEC `host=` (a dedicated origin, e.g. idp.browserid.me);
    // defaults to the broker's own domain when unset (shared origin — fine for
    // local/test). `TENANT_KEYSTORE_KEY` (64 hex chars) seals custodial tenant
    // private keys at rest; absent → tenant onboarding is refused.
    // Trusted web wallets (fallback-idp-api-v1 §3.1): the http(s) return
    // origins the ceremony pages deliver certs to, beyond our own origin.
    state.trusted_wallet_origins = browserid_broker::return_origin::from_env();
    tracing::info!(origins = ?state.trusted_wallet_origins, "Trusted wallet origins");
    state.staging_wallet_origins = browserid_broker::return_origin::staging_from_env(&config.domain);
    tracing::info!(origins = ?state.staging_wallet_origins, "Staging broker origins (a hosted domain's opt-in)");
    if let Some(h) = std::env::var("IDP_HOST").ok().filter(|s| !s.trim().is_empty()) {
        state.idp_host = h.trim().to_string();
    }
    match std::env::var("TENANT_KEYSTORE_KEY") {
        Ok(v) if !v.trim().is_empty() => {
            match browserid_broker::tenant_keys::KeystoreKey::from_env_value(&v) {
                Ok(k) => {
                    // Protocol v2 cutover: tenants onboarded under v1 get new keys.
                    match store.replace_v1_tenant_keys(|domain| k.generate_sealed(domain)) {
                        Ok(domains) if !domains.is_empty() => tracing::warn!(
                            ?domains,
                            "Replaced protocol v1 tenant keys; each domain must publish its new record (see /domains)"
                        ),
                        Ok(_) => {}
                        Err(e) => tracing::error!("replacing protocol v1 tenant keys: {e}"),
                    }
                    state.tenant_keystore = Some(k);
                    tracing::info!(idp_host = %state.idp_host, "Hosted-primary tenancy enabled");
                }
                Err(e) => tracing::error!("TENANT_KEYSTORE_KEY invalid, tenancy disabled: {e}"),
            }
        }
        _ => {}
    }
    // Server-side product analytics (auth-origin funnel). Enabled iff POSTHOG_TOKEN set.
    state.analytics = browserid_broker::analytics::Analytics::from_env();
    if state.analytics.enabled() {
        tracing::info!(salted = state.analytics.salted(), "PostHog server-side analytics enabled");
        // Audit 2026-11 Q13: without a per-deployment salt the distinct id
        // is a bare sha256(email) that anyone with PostHog access can confirm
        // from an email guess. Unset keeps the historical ids; production
        // should set it.
        if !state.analytics.salted() && browserid_broker::email::is_production_domain(&config.domain) {
            tracing::warn!(
                "{} is not set: PostHog distinct ids are unsalted sha256(email); set a per-deployment secret (audit 2026-11 Q13)",
                browserid_broker::analytics::ID_SALT_ENV
            );
        }
    }
    if let Some(quota) = std::env::var("AGENT_MAX_IDENTITIES")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        state.max_agent_identities_per_user = quota;
    }
    if state.agent_provisioning_enabled {
        tracing::info!(
            quota = state.max_agent_identities_per_user,
            "Agent provisioning enabled"
        );
    }
    // Claim-time authority hierarchy probes (browserid-ng-tsqk). On by
    // default; both fail open on transport errors, so an offline dev broker
    // behaves as before. ATPROTO_BRIDGE_URL="" disables the atproto lane,
    // MX_GATE=0 the MX gate.
    {
        use browserid_broker::authority::{AuthorityChecker, HandleProbe, MxProbe};
        let bridge_url = std::env::var("ATPROTO_BRIDGE_URL")
            .unwrap_or_else(|_| "https://bsky.browserid.me".to_string());
        let handles = if bridge_url.trim().is_empty() {
            HandleProbe::Disabled
        } else {
            HandleProbe::Bridge {
                url: bridge_url.trim().to_string(),
                http: reqwest::Client::new(),
            }
        };
        // Default the MX gate off wherever SMTP is disabled (dev/e2e): those
        // brokers stage addresses at fake domains — and example.com in
        // particular publishes a null MX (RFC 7505), which the gate rightly
        // reads as "accepts no mail".
        let mx_gate_on = std::env::var("MX_GATE")
            .map(|v| v != "0")
            .unwrap_or(!disable_smtp);
        let mx = if mx_gate_on {
            match browserid_broker::DnsFetcher::new() {
                Ok(f) => MxProbe::Dns(f),
                Err(e) => {
                    tracing::warn!("MX gate disabled — DNS fetcher unavailable: {e}");
                    MxProbe::Off
                }
            }
        } else {
            MxProbe::Off
        };
        // The same bridge that answers the presence probe is the one whose
        // attestations complete_handle_claim accepts.
        state.handle_attestor = bridge_url
            .trim()
            .strip_prefix("https://")
            .or_else(|| bridge_url.trim().strip_prefix("http://"))
            .map(|rest| rest.split('/').next().unwrap_or(rest).to_string())
            .filter(|h| !h.is_empty());
        state.authority = AuthorityChecker::new(handles, mx);
        tracing::info!(
            atproto_lane = state.authority.claim_url().as_deref().unwrap_or("disabled"),
            mx_gate = mx_gate_on,
            "claim-time authority hierarchy configured"
        );
    }
    // OIDC claim ceremony (browserid-ng-qer8): claim a Google-hosted mailbox
    // by signing in with Google. Enabled iff both halves of the Google OAuth
    // client are set; unconfigured, the whole bridge is inert.
    match (
        std::env::var("OIDC_GOOGLE_CLIENT_ID").ok().filter(|s| !s.trim().is_empty()),
        std::env::var("OIDC_GOOGLE_CLIENT_SECRET").ok().filter(|s| !s.trim().is_empty()),
    ) {
        (Some(id), Some(secret)) => {
            state.oidc = Some(browserid_broker::oidc::OidcRuntime::new(
                browserid_broker::oidc::OidcProvider::google(id.trim(), secret.trim()),
            ));
            tracing::info!("OIDC claim ceremony enabled (Google)");
        }
        (None, None) => {}
        _ => tracing::error!(
            "OIDC_GOOGLE_CLIENT_ID/SECRET must both be set; OIDC claim ceremony disabled"
        ),
    }

    let state = Arc::new(state);

    // Warm the DNS fallback fetcher at startup: auth_with_assertion uses the
    // non-initializing accessor, so a cold start otherwise fails the first
    // primary login with "DNS discovery not configured" until /verify has
    // initialized it (bean 888v).
    match state.fallback_fetcher().await {
        Ok(_) => tracing::info!("DNS fallback fetcher initialized"),
        Err(e) => tracing::warn!("DNS fallback fetcher init failed (primary login degraded): {e}"),
    }

    // Determine static files path (relative to workspace root or package root)
    let static_path = if std::path::Path::new("browserid-broker/static").exists() {
        "browserid-broker/static"
    } else {
        "static"
    };

    // Create router
    let app = routes::create_router_with_static_path(state, static_path);

    // Start server
    let addr = format!("0.0.0.0:{}", config.port);
    let listener = TcpListener::bind(&addr).await?;
    tracing::info!("Broker listening on http://{}", addr);
    tracing::info!("Support document at http://{}/.well-known/browserid", config.domain);

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await?;

    Ok(())
}
