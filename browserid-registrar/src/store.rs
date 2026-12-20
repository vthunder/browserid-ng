//! Registrar storage trait. The host (broker, or a self-hosting IdP)
//! provides the persistence; the registrar owns the semantics.

use crate::error::RegistrarError;
use crate::models::{
    AgentRegistrationRecord, DeviceCertRecord, NamespaceRecord, WarrantRecord, WarrantRequestRecord, SessionRecord, LoginCertRecord, LoginTokenRecord, ApprovalRecord,
};

pub type StoreResult<T> = Result<T, RegistrarError>;

/// The registrar's tables: pending warrant consent requests, the warrant
/// registry, the device-cert registry, and the revocation-status index space.
/// User ids are the host's account ids, opaque to the registrar.
pub trait RegistrarStore: Send + Sync {
    // --- Warrant consent requests (agent spec §6, v0.4) ---

    /// Store a new pending warrant consent request
    fn create_warrant_request(&self, req: WarrantRequestRecord) -> StoreResult<()>;

    /// Look up a warrant request by its poll code
    fn get_warrant_request(&self, code: &str) -> StoreResult<Option<WarrantRequestRecord>>;

    /// List a user's open (pending, unexpired) warrant requests, for the
    /// consent page
    fn list_pending_warrant_requests(&self, user_id: u64)
        -> StoreResult<Vec<WarrantRequestRecord>>;

    /// Resolve a pending request: approve with the signed warrant JWSs (one
    /// per grant, in grant order), or deny with `None`. Scoped to the owning
    /// user; errors with `WarrantRequestNotFound` if absent, another user's,
    /// or not pending.
    fn respond_warrant_request(
        &self,
        user_id: u64,
        code: &str,
        warrants: Option<&[String]>,
    ) -> StoreResult<()>;

    /// Record a poll (rate-limiting input), returning the previous
    /// last_polled_at
    fn touch_warrant_poll(&self, code: &str) -> StoreResult<Option<chrono::DateTime<chrono::Utc>>>;

    /// Replace a pending request in place (record-request claim: the proof
    /// verified, the approving account bound, status indexes allocated —
    /// spec §7.5). Keyed by `rec.code`; a missing row is
    /// `WarrantRequestNotFound`.
    fn update_warrant_request(&self, rec: &WarrantRequestRecord) -> StoreResult<()>;

    /// Delete a warrant request (single delivery / cleanup) — removes the
    /// audience and scope data entirely
    fn delete_warrant_request(&self, code: &str) -> StoreResult<()>;

    /// Drop expired warrant requests
    fn cleanup_expired_warrant_requests(&self) -> StoreResult<u64>;

    // --- Warrant registry (jipx) ---

    /// Record (or replace — upsert on user/agent/audience) an issued warrant
    fn upsert_warrant(&self, record: WarrantRecord) -> StoreResult<()>;

    /// The account's registered warrants, newest first
    fn list_warrants(&self, user_id: u64) -> StoreResult<Vec<WarrantRecord>>;

    /// Remove a warrant record (the signed JWS an agent holds stays valid
    /// until expiry — this only forgets the registry row). Scoped to the
    /// owning user; errors with `WarrantRequestNotFound` if absent.
    fn delete_warrant(&self, user_id: u64, warrant_id: u64) -> StoreResult<()>;

    /// Every registered warrant whose status index is `idx`, across
    /// accounts (registry-api-v1 §5.7: a manager names its grant by the
    /// warrant itself, and the registry finds the record by the warrant's
    /// status ref). Default: none, so a host without managed agents answers
    /// `not_found`.
    fn warrants_by_status_idx(&self, _idx: u64) -> StoreResult<Vec<WarrantRecord>> {
        Ok(Vec::new())
    }

    // --- Managed-agent registrations (registry-api-v1 §5.7) ---
    //
    // Keyed on (grantor, manager, agent), each already normalized by the
    // registrar. Defaults error (or list nothing) so hosts without the
    // table keep compiling.

    /// Store a registration unless one exists for its key; the stored row
    /// either way (so two racing registers return the same registration).
    fn insert_agent_registration(&self, _rec: AgentRegistrationRecord) -> StoreResult<AgentRegistrationRecord> {
        Err(RegistrarError::Internal("managed agents not supported by this host".into()))
    }
    fn get_agent_registration(&self, _grantor: &str, _manager: &str, _agent: &str) -> StoreResult<Option<AgentRegistrationRecord>> {
        Ok(None)
    }
    fn get_agent_registration_by_id(&self, _id: u64) -> StoreResult<Option<AgentRegistrationRecord>> {
        Ok(None)
    }
    /// The registrations under one (grantor, manager), oldest first.
    fn list_agent_registrations(&self, _grantor: &str, _manager: &str) -> StoreResult<Vec<AgentRegistrationRecord>> {
        Ok(Vec::new())
    }
    /// Replace a registration's signed object (re-signed after the list's
    /// key rotated). Its key and status ref never change.
    fn set_agent_registration_jws(&self, _id: u64, _registration: &str) -> StoreResult<bool> {
        Ok(false)
    }
    /// Replace a revoked registration with a new one for the same key: a
    /// new status ref, object and time. `false` if there is no such row.
    fn renew_agent_registration(&self, _id: u64, _status_uri: &str, _status_idx: u64, _registration: &str, _registered_at: chrono::DateTime<chrono::Utc>) -> StoreResult<bool> {
        Ok(false)
    }

    // --- Status entries (egr7): the revocation bitmap's index space ---

    /// Get (or allocate) the status index for `(kind, subject)` — e.g.
    /// ("identity", email) or ("warrant", composite grant key). Stable across
    /// re-mints/reissues so one bit covers every outstanding credential.
    fn get_or_allocate_status(&self, kind: &str, subject: &str) -> StoreResult<u64>;

    /// Flip the revocation bit for `(kind, subject)`. Ok(false) if no entry.
    fn set_status_revoked(&self, kind: &str, subject: &str) -> StoreResult<bool>;

    // --- Holder namespaces (holder-authorization model) ---

    /// Get (or lazily create) the opaque random prefix for one of the user's
    /// holder namespaces (e.g. `agents`, `services`). Holder ids are minted as
    /// `<prefix>.<rand>`, and `<ns>.*` warrants match on the prefix. The broker
    /// backs this with its per-user namespace registry; a self-hosting IdP that
    /// doesn't run one leaves this unimplemented (default: error).
    fn get_or_create_namespace(&self, _user_id: u64, _name: &str) -> StoreResult<String> {
        Err(RegistrarError::Internal(
            "holder namespace registry not supported by this host".into(),
        ))
    }

    /// Adopt `new_prefix` for a namespace while it is still unused (see the broker
    /// store's `adopt_namespace_prefix`). Used to default a foreign service's
    /// holder prefix into a `services` namespace. Default: no-op (`false`).
    fn adopt_namespace_prefix(&self, _user_id: u64, _name: &str, _new_prefix: &str) -> StoreResult<bool> {
        Ok(false)
    }

    /// Flip the revocation bit by index. Ok(false) if no entry.
    fn set_status_revoked_idx(&self, idx: u64) -> StoreResult<bool>;

    /// Clear the revocation bit by index (reactivate on re-authorization). The
    /// status subject/index is stable across reissues, so a fresh grant must
    /// un-revoke a bit a prior revoke may have set. Ok(false) if no entry.
    fn set_status_active_idx(&self, idx: u64) -> StoreResult<bool>;

    /// Whether an index is revoked (issuer-local authoritative check)
    fn is_status_revoked_idx(&self, idx: u64) -> StoreResult<bool>;

    /// All revoked indices plus the current max index (bitmap capacity)
    fn revoked_status_indices(&self) -> StoreResult<(Vec<u64>, u64)>;

    // --- Registry sessions (registry-api-v1 §4.5) ---
    //
    // Defaults error so hosts without the session lane keep compiling.

    fn create_session(&self, _rec: SessionRecord) -> StoreResult<()> {
        Err(RegistrarError::Internal("sessions not supported by this host".into()))
    }
    fn get_session(&self, _token_hash: &str) -> StoreResult<Option<SessionRecord>> {
        Err(RegistrarError::Internal("sessions not supported by this host".into()))
    }
    fn delete_session(&self, _token_hash: &str) -> StoreResult<bool> {
        Err(RegistrarError::Internal("sessions not supported by this host".into()))
    }
    fn cleanup_expired_sessions(&self) -> StoreResult<u64> {
        Ok(0)
    }

    // --- Login keys + login-page tokens (registry-api-v1 §4.2) ---

    fn insert_login_cert(&self, _rec: LoginCertRecord) -> StoreResult<u64> {
        Err(RegistrarError::Internal("login certs not supported by this host".into()))
    }
    fn list_login_certs(&self, _user_id: u64) -> StoreResult<Vec<LoginCertRecord>> {
        Err(RegistrarError::Internal("login certs not supported by this host".into()))
    }
    fn get_login_cert_by_kid(&self, _kid: &str) -> StoreResult<Option<LoginCertRecord>> {
        Err(RegistrarError::Internal("login certs not supported by this host".into()))
    }
    fn revoke_login_cert(&self, _user_id: u64, _id: u64) -> StoreResult<bool> {
        Err(RegistrarError::Internal("login certs not supported by this host".into()))
    }
    /// End every session bound to this login key (§4.5).
    fn end_sessions_on_login_key(&self, _user_id: u64, _id: u64) -> StoreResult<u64> {
        Ok(0)
    }
    /// Relabel a login key (§5.2.3).
    fn set_login_cert_label(&self, _user_id: u64, _id: u64, _label: &str) -> StoreResult<bool> {
        Err(RegistrarError::Internal("login keys not supported by this host".into()))
    }
    /// Record the device's holder on a login key (§5.2.4).
    fn set_login_cert_holder(&self, _user_id: u64, _id: u64, _holder: &str) -> StoreResult<()> {
        Err(RegistrarError::Internal("login keys not supported by this host".into()))
    }
    /// Revoke every login key recorded with this holder (§5.6); the ids.
    fn revoke_login_certs_for_holder(&self, _user_id: u64, _holder: &str) -> StoreResult<Vec<u64>> {
        Ok(Vec::new())
    }
    /// Take (spend) a login-page token: the account it was minted for and
    /// how the page authenticated the user.
    fn take_login_token(&self, _token_hash: &str) -> StoreResult<Option<LoginTokenRecord>> {
        Err(RegistrarError::Internal("login tokens not supported by this host".into()))
    }

    /// Mint a one-time login-page token for `user_id` recording `method`
    /// (§4.2 `enrolled_by`) and `detail`; the raw token.
    fn create_login_token(&self, _user_id: u64, _method: &str, _detail: Option<&str>) -> StoreResult<String> {
        Err(RegistrarError::Internal("login tokens not supported by this host".into()))
    }

    // --- Device approvals (registry-api-v1 §5.2.8, bean puo8) ---

    fn create_approval(&self, _rec: ApprovalRecord) -> StoreResult<()> {
        Err(RegistrarError::Internal("approvals not supported by this host".into()))
    }
    fn get_approval(&self, _id: &str) -> StoreResult<Option<ApprovalRecord>> {
        Ok(None)
    }
    /// Open (unanswered, unexpired) approvals on the account, oldest first.
    fn list_pending_approvals(&self, _user_id: u64) -> StoreResult<Vec<ApprovalRecord>> {
        Ok(Vec::new())
    }
    /// Answer an approval: the approving key and the token (approved), or
    /// neither (denied).
    fn resolve_approval(&self, _id: &str, _approved_by: Option<u64>, _token: Option<&str>) -> StoreResult<()> {
        Err(RegistrarError::Internal("approvals not supported by this host".into()))
    }
    /// Hand out the approval's token once; `None` after.
    fn take_approval_token(&self, _id: &str) -> StoreResult<Option<String>> {
        Ok(None)
    }

    // --- Account policy (registry-api-v1 §4.2, bean noqd) ---

    /// The account's stored policy JSON, if any.
    fn get_account_policy(&self, _user_id: u64) -> StoreResult<Option<String>> {
        Ok(None)
    }
    fn set_account_policy(&self, _user_id: u64, _policy_json: &str) -> StoreResult<()> {
        Err(RegistrarError::Internal("account policy not supported by this host".into()))
    }

    // --- Device certs (DC Phase 3/4): durable, revocable IdP-signed certs ---

    /// Persist an issued device/config cert (upsert on its pubkey). Returns
    /// the row id.
    fn insert_device_cert(&self, rec: DeviceCertRecord) -> StoreResult<u64>;

    /// Look up a device cert by its public key (base64)
    fn get_device_cert_by_pubkey(&self, pubkey: &str) -> StoreResult<Option<DeviceCertRecord>>;

    /// List a user's device certs (active and revoked)
    fn list_device_certs(&self, user_id: u64) -> StoreResult<Vec<DeviceCertRecord>>;

    /// Soft-revoke a device cert. Scoped to the owning user; errors with
    /// `DeviceCertNotFound` if it doesn't exist or belongs to someone else.
    fn revoke_device_cert(&self, user_id: u64, cert_id: u64) -> StoreResult<()>;

    // --- Holder registry (registry-api-v1 §5.4) ---
    //
    // Defaults error so hosts without a holder registry keep compiling; the
    // §5.4 endpoints are then simply unavailable on them (and §5.4's cookie
    // siblings never existed there).

    /// The user's holder namespaces.
    fn list_namespaces(&self, _user_id: u64) -> StoreResult<Vec<NamespaceRecord>> {
        Err(RegistrarError::Internal("holder registry not supported by this host".into()))
    }

    /// Create a namespace with a fresh random prefix. Errors if the name is
    /// taken.
    fn create_namespace(&self, _user_id: u64, _name: &str, _label: &str) -> StoreResult<()> {
        Err(RegistrarError::Internal("holder registry not supported by this host".into()))
    }

    /// Relabel a namespace (the `name`/`prefix` are immutable).
    fn set_namespace_label(&self, _user_id: u64, _name: &str, _label: &str) -> StoreResult<()> {
        Err(RegistrarError::Internal("holder registry not supported by this host".into()))
    }

    /// Delete a namespace row. The store MAY refuse a non-empty namespace;
    /// callers pre-check occupancy for the §5.4 `namespace_not_empty` reason.
    fn delete_namespace(&self, _user_id: u64, _name: &str) -> StoreResult<()> {
        Err(RegistrarError::Internal("holder registry not supported by this host".into()))
    }

    /// The user's holder labels, keyed by holder id.
    fn get_holder_labels(
        &self,
        _user_id: u64,
    ) -> StoreResult<std::collections::HashMap<String, String>> {
        Err(RegistrarError::Internal("holder registry not supported by this host".into()))
    }

    /// Set (or replace) the friendly label for one holder id.
    fn set_holder_label(&self, _user_id: u64, _holder_id: &str, _label: &str) -> StoreResult<()> {
        Err(RegistrarError::Internal("holder registry not supported by this host".into()))
    }


    /// Delete a holder's cert rows + label (revocation is the caller's job —
    /// `forget_holder_core` flips the bits first). Returns rows removed.
    fn forget_holder(&self, _user_id: u64, _holder: &str) -> StoreResult<u64> {
        Err(RegistrarError::Internal("holder registry not supported by this host".into()))
    }
}
