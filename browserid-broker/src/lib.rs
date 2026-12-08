//! BrowserID-NG Fallback Broker
//!
//! A fallback identity provider for domains that don't implement
//! native BrowserID support. Similar to Mozilla's login.persona.org.

pub mod account_auth;
pub mod analytics;
pub mod authority;
pub mod config;
pub mod crypto;
pub mod dns_fetcher;
pub mod email;
pub mod error;
pub mod fallback_fetcher;
pub mod membership;
pub mod mint;
pub mod proof_fetch;
pub mod registrar_glue;
pub mod return_origin;
pub mod routes;
pub mod oidc;
pub mod state;
pub mod store;
pub mod tenant_keys;
pub mod verifier;

pub use config::{load_or_generate_keypair, Config};
pub use dns_fetcher::DnsFetcher;
pub use email::{
    check_also_log_codes, choose_sender, ConsoleEmailSender, EmailSender, MailAndLog, SenderChoice, SmtpConfig,
    SmtpEmailSender, ALSO_LOG_CODES_ENV,
};
pub use fallback_fetcher::{Discoverer, FallbackFetcher, FallbackResult};
pub use state::AppState;
pub use store::{
    EmailType, InMemorySessionStore, InMemoryUserStore, SessionStore, SqliteStore, UserStore,
};
