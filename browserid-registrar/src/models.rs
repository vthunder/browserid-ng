//! Registrar-owned records. User accounts belong to the host (IdP/broker);
//! the registrar refers to them by an opaque `u64` id.

use chrono::{DateTime, Utc};

/// A pending warrant consent request (agent spec §6, v0.4). Created by an
/// agent's `warrant` request against a registered provisioning cert; resolved
/// by the delegator on the consent page, which signs the warrants client-side
/// with the identity key (the registrar never holds it). The row is the poll
/// *code* — single delivery, deleted on handover. The issued warrants
/// themselves persist in [`WarrantRecord`]s (jipx).
#[derive(Debug, Clone)]
pub struct WarrantRequestRecord {
    /// High-entropy opaque code — the poll credential (single delivery)
    pub code: String,
    /// Which consent flow this row belongs to (spec §7.5): the agent JIT flow,
    /// an audience-raised connection grant request, or a grantor-initiated
    /// authoring ceremony. The two record kinds carry [`RecordRequestMeta`].
    pub kind: RequestKind,
    /// Connection/authoring extras — the audience-proof challenge state and,
    /// for connections, the client descriptor + broker-minted `binding.id`.
    /// `None` on agent rows.
    pub meta: Option<RecordRequestMeta>,
    /// The delegator's account
    pub user_id: u64,
    pub delegator_email: String,
    /// The agent identity the warrant is for (`<name>@<idp-domain>`)
    pub agent_email: String,
    /// The agent's opaque holder id (copied from its device cert). Consent binds
    /// the warrant to it — `<id>` for isolation, or its `<ns>.*` prefix.
    pub holder: String,
    /// Label of the provisioning cert that raised the request (display)
    pub label: String,
    /// The request's GRANTOR pin, normalized (t1jp): `*` = approver's choice;
    /// a concrete email = pinned (approve/deny only). A `self` pin arrives
    /// normalized to the agent identity itself.
    pub grantor: String,
    /// The agent's own account of why it wants this (eywc) — displayed
    /// quoted and marked unverified.
    pub message: Option<String>,
    /// The requested grants — one per RP audience, each with its own scopes
    /// (audiences verbatim from RP challenges). Approval yields one
    /// single-audience warrant per grant.
    pub grants: Vec<WarrantGrantItem>,
    pub status: WarrantRequestStatus,
    /// The signed warrant JWSs (one per grant, same order), present once
    /// approved
    pub warrants: Option<Vec<String>>,
    /// External request (§6.6): raised by a service agent certified by a
    /// foreign IdP, not by a registered provisioning credential. External
    /// rows are redirect-tied — reachable only via their `/consent/<code>`
    /// link, never listed in the pending inbox — and rate-limited per
    /// delegator.
    pub external: bool,
    /// Where the consent page sends the browser after a successful approval
    /// (the OAuth authorization-code lane's bounce back to the gateway).
    /// Origin-validated at request time against the requesting service —
    /// its identity domain or a requested grant's audience origin — so the
    /// page only ever redirects somewhere the requester provably is.
    pub return_url: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub last_polled_at: Option<DateTime<Utc>>,
}

/// One grant inside a pending warrant request
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WarrantGrantItem {
    pub audience: String,
    /// Scope ENTRIES (spec §5): a bare string or `{ scope, …parameters }`.
    /// Preserved verbatim into the signed warrant; an entry's identity for
    /// fingerprints and status subjects is its scope string.
    #[serde(default)]
    pub scopes: Vec<browserid_core::ScopeEntry>,
    /// Status index allocated for this grant (egr7) — the consent page
    /// embeds it in the warrant it signs
    #[serde(default)]
    pub status_idx: Option<u64>,
    /// Authoring ceremony only (spec §7.5): the row's GRANTEE — an exact
    /// email or an admission grantee matcher (`*` / `*@<domain>`). `None` on
    /// agent/connection rows (the grantee is the agent / the approver).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grantee: Option<String>,
}

/// Which consent flow a pending request belongs to (spec §7.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestKind {
    /// The agent JIT flow: a device-key-signed request, presentation records.
    Agent,
    /// Audience-raised connection grant request → one v2 `connection` record.
    Connection,
    /// Grantor-initiated authoring ceremony → v2 policy records.
    Authoring,
    /// The registry telling the user an identity changed hands
    /// (registry-api-v1 §5.3); nothing to answer.
    Notice,
}

impl RequestKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            RequestKind::Agent => "agent",
            RequestKind::Connection => "connection",
            RequestKind::Authoring => "authoring",
            RequestKind::Notice => "notice",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "agent" => Some(RequestKind::Agent),
            "connection" => Some(RequestKind::Connection),
            "authoring" => Some(RequestKind::Authoring),
            "notice" => Some(RequestKind::Notice),
            _ => None,
        }
    }
}

/// Extras carried by connection / authoring requests (spec §7.5): the
/// audience-proof challenge state, and the connection's client descriptor +
/// broker-minted `binding.id`. Persisted as one JSON column.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct RecordRequestMeta {
    /// The audience-proof challenge nonce the resource must publish.
    pub challenge: String,
    /// Set once the broker has fetched and byte-compared the proof document;
    /// the consent page will not render the request before this is true.
    #[serde(default)]
    pub proof_ok: bool,
    /// Connection only: the enforceable client datum (registered redirect-URI
    /// host, verbatim from the request).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_host: Option<String>,
    /// Connection only: display-only client name — unverified everywhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    /// Connection only: the broker-minted `binding.id` (§6.6 invariant 5),
    /// minted with the request and bound to the record signed at consent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_id: Option<String>,
    /// Notice only (registry-api-v1 §5.3): what changed hands.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<NoticeMeta>,
}

/// The payload of a `kind: "notice"` inbox item (registry-api-v1 §5.3).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NoticeMeta {
    pub identity: String,
    /// `"left"` (transferred, taken over, or detached) or `"returned"`.
    pub reason: String,
    pub at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarrantRequestStatus {
    Pending,
    Approved,
    Denied,
}

impl WarrantRequestStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            WarrantRequestStatus::Pending => "pending",
            WarrantRequestStatus::Approved => "approved",
            WarrantRequestStatus::Denied => "denied",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(WarrantRequestStatus::Pending),
            "approved" => Some(WarrantRequestStatus::Approved),
            "denied" => Some(WarrantRequestStatus::Denied),
            _ => None,
        }
    }
}

impl WarrantRequestRecord {
    pub fn is_expired(&self) -> bool {
        Utc::now() > self.expires_at
    }
}

/// A durable record of an IdP-signed device/config cert (DC Phase 3/4).
/// Persisted so certs are listable and revocable; revoking flips the cert's
/// status bit (shared status-list index space, egr7).
#[derive(Debug, Clone)]
pub struct DeviceCertRecord {
    pub id: u64,
    pub user_id: u64,
    /// Emails (or single-`*` globs) the cert authorizes
    pub identities: Vec<String>,
    /// "authentication" | "authorization"
    pub purpose: String,
    /// The broker-assigned opaque holder id (`<ns>.<id>`) this cert acts as.
    pub holder: String,
    /// The device (or config) public key, base64 — UNIQUE registry key
    pub pubkey: String,
    /// Issuing IdP domain
    pub iss: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    /// The status-list URI `status_idx` indexes into (which revocation
    /// authority — bean pbzn). None on legacy rows.
    pub status_uri: Option<String>,
    /// The cert's status-list index (its revocation bit), when it has one
    pub status_idx: Option<u64>,
    /// The login key the cert was attached under (§5.2.4): the device it
    /// belongs to. None for rows recorded by the issuer role or by agent
    /// provisioning.
    pub login_key_id: Option<u64>,
}

impl DeviceCertRecord {
    pub fn is_active(&self) -> bool {
        self.revoked_at.is_none()
    }
}

/// A login key enrolled on an account (registry-api-v1 §4.2): the device's
/// own credential, which opens sessions and signs every call. (The type
/// keeps its historical name; `cert` is empty for keys enrolled since the
/// registry stopped issuing login certs.)
#[derive(Debug, Clone)]
pub struct LoginCertRecord {
    pub id: u64,
    pub user_id: u64,
    pub kid: String,
    pub pubkey: String,
    pub label: Option<String>,
    /// The device's holder, once certs were recorded under this key (§5.2.4).
    pub holder: Option<String>,
    pub cert: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub status_idx: Option<u64>,
    /// How the key was enrolled (§4.2): `password`, `proofs`, `approval`.
    pub enrolled_by: String,
    /// What that was: the identities proven (JSON array) or the approving
    /// key's kid.
    pub enrolled_with: Option<String>,
}

/// A pending "approve a new device" ceremony (§5.2.8, bean puo8).
#[derive(Debug, Clone)]
pub struct ApprovalRecord {
    /// Secret handle the opener polls by.
    pub id: String,
    pub user_id: u64,
    /// The code the new device shows, e.g. `ABC-234`.
    pub code: String,
    /// The new device, as far as its User-Agent says.
    pub label: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    /// The login key that approved, once one has.
    pub approved_by: Option<u64>,
    pub denied: bool,
    /// The one-time login token minted on approval, until the poll takes it.
    pub token: Option<String>,
}

/// A one-time login-page token as the registry sees it: the account it
/// is bound to and how the page authenticated the user.
#[derive(Debug, Clone)]
pub struct LoginTokenRecord {
    pub user_id: u64,
    pub method: String,
    pub detail: Option<String>,
}

impl LoginCertRecord {
    pub fn is_live(&self) -> bool {
        self.revoked_at.is_none() && self.expires_at > Utc::now()
    }
}

/// A registry session (registry-api-v1 §4.5): a token on one account,
/// bound to the login key that opened it.
#[derive(Debug, Clone)]
pub struct SessionRecord {
    pub token_hash: String,
    pub user_id: u64,
    /// The login key the session is bound to. `None` only on rows from
    /// before login keys, which no longer authenticate.
    pub login_key_id: Option<u64>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl SessionRecord {
    pub fn is_expired(&self) -> bool {
        Utc::now() > self.expires_at
    }
}

/// A registered warrant (jipx): the delegator's own record of a grant they
/// signed — one agent at one audience. Kept per account (shown only to the
/// delegator's session), upserted on (user, agent, audience) so a reissue
/// replaces its predecessor. The substrate for per-warrant revocation (egr7).
#[derive(Debug, Clone)]
pub struct WarrantRecord {
    pub id: u64,
    pub user_id: u64,
    pub delegator_email: String,
    pub agent_email: String,
    pub audience: String,
    pub scopes: Vec<String>,
    /// The signed warrant JWS
    pub warrant: String,
    /// The warrant's status index (from its `status` claim), when it has one
    pub status_idx: Option<u64>,
    /// Device-cert-model holder matcher (`*` / `<ns>.*` / `<id>`)
    pub holder: Option<String>,
    /// The config (authorization) device cert JWS that signed this warrant —
    /// presented alongside it in the 4-object bundle
    pub config_cert: Option<String>,
    /// Connection records only (spec §5): the record's broker-minted
    /// `binding.id`. Keys the registry pairing (§6.6 invariant 5) and keeps
    /// two connections to the same audience as distinct rows.
    pub binding_id: Option<String>,
    pub signed_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// A holder-namespace registry row (holder-authorization model): a
/// user-organized bucket of holders. `prefix` is the stored random dot-prefix
/// every holder in the namespace shares (`<prefix>.…`), so a `<prefix>.*`
/// warrant matcher covers the whole namespace; `label` is the user-facing
/// name, editable without touching the opaque prefix.
#[derive(Debug, Clone)]
pub struct NamespaceRecord {
    pub name: String,
    pub prefix: String,
    pub label: String,
}

/// One managed-agent registration (registry-api-v1 §5.7): the registry's
/// signed statement that `agent` is registered under `manager` for
/// `grantor`, and where the agent's revocation bit is. One per
/// `(grantor, manager, agent)`; the three are stored normalized (domain
/// lowercased, local part exact). It names no grant.
#[derive(Debug, Clone)]
pub struct AgentRegistrationRecord {
    pub id: u64,
    pub grantor: String,
    pub manager: String,
    pub agent: String,
    /// The status list the agent's bit is on, and the bit.
    pub status_uri: String,
    pub status_idx: u64,
    /// The signed registration (`browserid-agent-registration-v1`).
    pub registration: String,
    pub registered_at: DateTime<Utc>,
}
