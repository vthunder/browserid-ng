//! Broker error types

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum BrokerError {
    #[error("User not found")]
    UserNotFound,

    #[error("Email not found")]
    EmailNotFound,

    #[error("Email already exists")]
    EmailAlreadyExists,

    #[error("Invalid credentials")]
    InvalidCredentials,

    #[error("Too many login attempts; please wait and try again")]
    LoginRateLimited,

    #[error("Invalid verification code")]
    InvalidVerificationCode,

    #[error("Verification code expired")]
    VerificationExpired,

    #[error("Not authenticated")]
    NotAuthenticated,

    /// Step-up required by the mint chokepoint (browserid-ng-u4xz): the
    /// session is only Lightweight and this mint needs the account password.
    /// 401 with a stable reason so the dialog can branch into the password
    /// screen instead of a generic error.
    #[error("password required")]
    PasswordRequired,

    /// The cookie session is not bound to a registry login key enrolled on
    /// the account (bean 160l): it proved an identity, but the registry has
    /// not admitted this browser. 403 with the stable reason `not_admitted`;
    /// the dialog and account page treat it like `login_required`.
    #[error("not_admitted")]
    NotAdmitted,

    #[error("Invalid CSRF token")]
    InvalidCsrf,

    #[error("Email not verified")]
    EmailNotVerified,

    #[error("Email verification expired (re-verification required)")]
    EmailVerificationExpired,

    #[error("Password too short (minimum 8 characters)")]
    PasswordTooShort,

    #[error("Password too long (maximum 80 characters)")]
    PasswordTooLong,

    #[error("Invalid email address")]
    InvalidEmail,

    #[error("Tenant already exists")]
    TenantExists,

    #[error("Tenant not found")]
    TenantNotFound,

    #[error("Roster entry already exists")]
    RosterEntryExists,

    /// Too many verification/reset emails to an address; the value is the number
    /// of seconds the caller must wait before requesting another.
    #[error("Too many requests; retry in {0}s")]
    EmailRateLimited(i64),

    #[error("Validation error: {0}")]
    ValidationError(String),

    #[error("Internal error: {0}")]
    Internal(String),

    #[error("DNSSEC validation failed for domain {domain}")]
    DnssecValidationFailed { domain: String },

    #[error("Discovery failed: {0}")]
    Discovery(String),

    #[error("Invalid assertion: {0}")]
    InvalidAssertion(String),

    #[error("Invalid provisioning request: {0}")]
    InvalidProvisioningRequest(String),

    #[error("Provisioning not endorsed: {0}")]
    NotEndorsed(String),

    #[error("Provisioning certificate not found")]
    ProvisioningCertNotFound,

    #[error("Provisioning refused by policy: {0}")]
    PolicyRefused(String),

    /// Reservation collision — carries the specific unavailable names so the
    /// UI can tell the user which handles to change.
    #[error("some requested handles are unavailable")]
    NamesTaken(Vec<String>),

    #[error("Agent identity quota exceeded")]
    QuotaExceeded,

    #[error("Agent provisioning is not enabled")]
    AgentProvisioningDisabled,

    #[error("Warrant request not found")]
    WarrantRequestNotFound,

    #[error("Device certificate not found")]
    DeviceCertNotFound,

    #[error("Polling too fast")]
    PollTooFast,

    /// The domain's claim-time authority is atproto (browserid-ng-tsqk): its
    /// identities are proven at the bridge via atproto OAuth, never by
    /// mailing a code — a mailbox at a handle domain is not the owner.
    ///
    /// Copy note: the identity is the EMAIL (`me@<handle>`); the bare handle
    /// is only how ownership is proven. The message must never read as "use
    /// the handle instead" — it teaches the address form and says how that
    /// address gets verified.
    #[error("{0} is a Bluesky handle, so addresses there (like me@{0}) are verified with a Bluesky sign-in, not an emailed code")]
    DomainProvenByAtproto(String),

    /// The domain's addresses are proved by a Google sign-in known to work
    /// for them; a mailed code no longer proves one.
    #[error("addresses at {0} are verified with a Google sign-in, not an emailed code")]
    DomainProvenByOidc(String),

    /// No proof method for the domain: no primary, no handle binding, no MX.
    #[error("{0} does not accept mail, so ownership of an address there cannot be verified")]
    DomainUnprovable(String),
}

/// Structured JSON 400 for malformed API requests (a rejected JSON body,
/// missing fields, wrong content type). Agents can't parse axum's plain-text
/// rejections; this gives them a machine-readable code + a pointer at the
/// OpenAPI spec instead.
pub fn bad_request_json(message: impl Into<String>) -> Response {
    let body = json!({
        "error": {
            "code": "bad_request",
            "message": message.into(),
            "hint": "Send a JSON body matching this endpoint's schema in the OpenAPI spec.",
            "docs": "https://browserid.me/openapi.json",
        }
    });
    (StatusCode::BAD_REQUEST, axum::Json(body)).into_response()
}

impl IntoResponse for BrokerError {
    fn into_response(self) -> Response {
        // Reservation collisions carry the specific unavailable names.
        if let BrokerError::NamesTaken(taken) = &self {
            let body = json!({
                "success": false,
                "reason": "some requested handles are unavailable",
                "taken": taken,
            });
            return (StatusCode::CONFLICT, axum::Json(body)).into_response();
        }
        // Rate limiting carries a human message + machine-readable retry_after.
        if let BrokerError::EmailRateLimited(secs) = &self {
            let mins = (*secs + 59) / 60;
            let wait = if *secs >= 60 {
                format!("about {mins} minute{}", if mins == 1 { "" } else { "s" })
            } else {
                format!("{secs} seconds")
            };
            let body = json!({
                "success": false,
                "reason": format!("A code was just sent — please wait {wait} before requesting another."),
                "retry_after": secs,
            });
            return (StatusCode::TOO_MANY_REQUESTS, axum::Json(body)).into_response();
        }
        // The Display strings for these carry the domain, so borrow them
        // into the match's lifetime.
        let reason_buf = self.to_string();
        let (status, message) = match &self {
            BrokerError::UserNotFound => (StatusCode::NOT_FOUND, "User not found"),
            BrokerError::EmailNotFound => (StatusCode::NOT_FOUND, "Email not found"),
            BrokerError::EmailAlreadyExists => (StatusCode::CONFLICT, "Email already exists"),
            BrokerError::InvalidCredentials => (StatusCode::UNAUTHORIZED, "Invalid credentials"),
            BrokerError::LoginRateLimited => {
                (StatusCode::TOO_MANY_REQUESTS, "Too many login attempts; please wait and try again")
            }
            BrokerError::InvalidVerificationCode => {
                (StatusCode::BAD_REQUEST, "Invalid verification code")
            }
            BrokerError::VerificationExpired => {
                (StatusCode::BAD_REQUEST, "Verification code expired")
            }
            BrokerError::NotAuthenticated => (StatusCode::UNAUTHORIZED, "Not authenticated"),
            BrokerError::PasswordRequired => (StatusCode::UNAUTHORIZED, "password required"),
            BrokerError::NotAdmitted => (StatusCode::FORBIDDEN, "not_admitted"),
            BrokerError::InvalidCsrf => (StatusCode::FORBIDDEN, "Invalid CSRF token"),
            BrokerError::EmailNotVerified => (StatusCode::FORBIDDEN, "Email not verified"),
            BrokerError::EmailVerificationExpired => {
                (StatusCode::FORBIDDEN, "Email verification expired (re-verification required)")
            }
            BrokerError::PasswordTooShort => {
                (StatusCode::BAD_REQUEST, "Password too short (minimum 8 characters)")
            }
            BrokerError::PasswordTooLong => {
                (StatusCode::BAD_REQUEST, "Password too long (maximum 80 characters)")
            }
            BrokerError::InvalidEmail => (StatusCode::BAD_REQUEST, "Invalid email address"),
            BrokerError::ValidationError(msg) => (StatusCode::BAD_REQUEST, msg.as_str()),
            BrokerError::Internal(msg) => {
                tracing::error!("Internal error: {}", msg);
                (StatusCode::INTERNAL_SERVER_ERROR, "Internal server error")
            }
            BrokerError::DnssecValidationFailed { domain } => {
                tracing::warn!("DNSSEC validation failed for domain: {}", domain);
                (StatusCode::BAD_REQUEST, "DNSSEC validation failed")
            }
            BrokerError::Discovery(msg) => {
                tracing::error!("Discovery failed: {}", msg);
                (StatusCode::BAD_GATEWAY, "Discovery failed")
            }
            BrokerError::InvalidAssertion(msg) => (StatusCode::BAD_REQUEST, msg.as_str()),
            BrokerError::InvalidProvisioningRequest(msg) => (StatusCode::BAD_REQUEST, msg.as_str()),
            BrokerError::NotEndorsed(msg) => (StatusCode::UNAUTHORIZED, msg.as_str()),
            BrokerError::ProvisioningCertNotFound => {
                (StatusCode::NOT_FOUND, "Provisioning certificate not found")
            }
            BrokerError::PolicyRefused(msg) => (StatusCode::FORBIDDEN, msg.as_str()),
            // Handled above with a structured body; unreachable here.
            BrokerError::NamesTaken(_) => (StatusCode::CONFLICT, "handles unavailable"),
            BrokerError::EmailRateLimited(_) => (StatusCode::TOO_MANY_REQUESTS, "too many requests"),
            BrokerError::QuotaExceeded => {
                (StatusCode::TOO_MANY_REQUESTS, "Agent identity quota exceeded")
            }
            BrokerError::AgentProvisioningDisabled => {
                (StatusCode::NOT_FOUND, "Agent provisioning is not enabled")
            }
            BrokerError::WarrantRequestNotFound => {
                (StatusCode::NOT_FOUND, "Warrant request not found")
            }
            BrokerError::DeviceCertNotFound => {
                (StatusCode::NOT_FOUND, "Device certificate not found")
            }
            BrokerError::PollTooFast => (StatusCode::TOO_MANY_REQUESTS, "Polling too fast"),
            BrokerError::TenantExists => (StatusCode::CONFLICT, "Tenant already exists"),
            BrokerError::TenantNotFound => (StatusCode::NOT_FOUND, "Tenant not found"),
            BrokerError::RosterEntryExists => {
                (StatusCode::CONFLICT, "Roster entry already exists")
            }
            BrokerError::DomainProvenByAtproto(_) | BrokerError::DomainProvenByOidc(_) | BrokerError::DomainUnprovable(_) => {
                (StatusCode::FORBIDDEN, reason_buf.as_str())
            }
        };

        let body = json!({ "success": false, "reason": message });
        (status, axum::Json(body)).into_response()
    }
}

// Discovery errors from the shared verifier crate map onto the broker's
// existing variants so the HTTP response mapping above applies unchanged.
impl From<browserid_verifier::VerifierError> for BrokerError {
    fn from(e: browserid_verifier::VerifierError) -> Self {
        match e {
            browserid_verifier::VerifierError::DnssecValidationFailed { domain } => {
                BrokerError::DnssecValidationFailed { domain }
            }
            browserid_verifier::VerifierError::Discovery(msg) => BrokerError::Discovery(msg),
        }
    }
}
