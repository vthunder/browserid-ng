//! Storage abstractions for the broker

pub mod memory;
pub mod models;
pub mod sqlite;

pub use memory::{InMemorySessionStore, InMemoryUserStore};
pub use models::*;
pub use sqlite::SqliteStore;

use crate::error::BrokerError;
use chrono::Utc;
use std::collections::HashMap;

/// Result type for store operations
pub type StoreResult<T> = Result<T, BrokerError>;

/// Trait for user and email storage
pub trait UserStore: Send + Sync {
    /// Create a new user with the given password hash
    fn create_user(&self, password_hash: &str) -> StoreResult<UserId>;

    /// Create a user without a password (for primary-only users)
    fn create_user_no_password(&self) -> StoreResult<UserId>;

    /// Get a user by ID
    fn get_user(&self, user_id: UserId) -> StoreResult<Option<User>>;

    /// Get a user by email address
    fn get_user_by_email(&self, email: &str) -> StoreResult<Option<User>>;

    /// Add an email to a user's account
    fn add_email(&self, user_id: UserId, email: &str, verified: bool) -> StoreResult<()>;

    /// Add email with type tracking
    fn add_email_with_type(
        &self,
        user_id: UserId,
        email: &str,
        verified: bool,
        email_type: EmailType,
    ) -> StoreResult<()>;

    /// List all emails for a user
    fn list_emails(&self, user_id: UserId) -> StoreResult<Vec<Email>>;

    /// Mark an email as verified
    fn verify_email(&self, email: &str) -> StoreResult<()>;

    /// Overwrite an email's `verified_at` timestamp. Test/support tooling
    /// for the uboq freshness window (`mint::verification_stale`); no
    /// production path calls it.
    fn set_email_verified_at(
        &self,
        email: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> StoreResult<()>;

    /// Remove an email from a user's account
    fn remove_email(&self, user_id: UserId, email: &str) -> StoreResult<()>;

    /// Reassign an existing email to `to_user_id`, moving it off whatever account
    /// currently owns it — per-email transfer on proof of ownership (Persona
    /// semantics). Errors with `EmailNotFound` if the email doesn't exist.
    /// Callers are responsible for deleting a former account left with no emails.
    fn transfer_email(&self, email: &str, to_user_id: UserId) -> StoreResult<()>;

    /// Set (or clear) an email's parent — the controlling identity for a
    /// subordinate/derived email (mingo-cm8z). Private account metadata; callers
    /// must ensure both emails belong to the same account. `None` clears it.
    fn set_parent_email(&self, email: &str, parent_email: Option<&str>) -> StoreResult<()>;

    /// Set (or clear) an email's USER-CHOSEN display name (Flow I step 2,
    /// eywc) — only meaningful for agent identities today. `None` clears it.
    /// INTERNAL: never published; see `Email::display_name`.
    fn set_email_display_name(&self, email: &str, display_name: Option<&str>) -> StoreResult<()>;

    /// Set (or clear) an email's PUBLIC byline (bean tmk8) — what services
    /// display next to this identity's actions. `None` clears it (services
    /// fall back to the email local-part).
    fn set_email_public_name(&self, email: &str, public_name: Option<&str>) -> StoreResult<()>;

    /// Record how ownership of this identity was proven (browserid-ng-tsqk).
    /// Emails default to `smtp` on insert; the handle-attestation route
    /// flips its identities to `atproto`.
    fn set_email_proof(
        &self,
        email: &str,
        proof: ProofMethod,
        subject: Option<&str>,
    ) -> StoreResult<()>;

    /// Store a pending verification. It replaces any earlier one of the
    /// same kind for the same address: the code mailed last is the one that
    /// works. Kept side by side, a later code was checked against an earlier
    /// unused one and refused as invalid (seen on staging, 2026-12-08).
    fn create_pending(&self, pending: PendingVerification) -> StoreResult<()>;

    /// Delete a pending verification: the one for its address and kind
    /// that carries its code. A code is only ever looked up under its
    /// address and kind (`get_pending_by_email`); two addresses may be
    /// mailed the same six digits.
    fn delete_pending(&self, pending: &PendingVerification) -> StoreResult<()>;

    /// Delete expired pending verifications (older than given duration)
    fn cleanup_expired_pending(&self, max_age_minutes: i64) -> StoreResult<u64>;

    /// Update a user's password hash
    fn update_password(&self, user_id: UserId, password_hash: &str) -> StoreResult<()>;

    /// Delete a user and all their associated data (emails, pending verifications)
    fn delete_user(&self, user_id: UserId) -> StoreResult<()>;

    /// Get pending verification by email and type
    fn get_pending_by_email(
        &self,
        email: &str,
        verification_type: VerificationType,
    ) -> StoreResult<Option<PendingVerification>>;

    /// Update email's last_used_as when type changes
    fn update_email_last_used(&self, email: &str, email_type: EmailType) -> StoreResult<()>;

    /// Get email record by address
    fn get_email(&self, email: &str) -> StoreResult<Option<Email>>;

    /// Check if user has a password set (non-empty password_hash)
    fn has_password(&self, user_id: UserId) -> StoreResult<bool>;

    /// Set password for a user (for transition cases)
    fn set_password(&self, user_id: UserId, password_hash: &str) -> StoreResult<()>;

    /// Clear an email's verified flag — used to revoke agent identities
    /// (re-mints then fail the ordinary verified check; certs age out)
    fn unverify_email(&self, email: &str) -> StoreResult<()>;

    /// Stamp the moment a VISIBLE bridge ceremony proved this address (lrhe):
    /// the visibility policy shows the ceremony on first link and then again
    /// whenever this stamp goes stale, letting routine renewals stay silent.
    fn set_email_interactive_proof_now(&self, email: &str) -> StoreResult<()>;

    /// When this address last passed a VISIBLE bridge ceremony; `None` =
    /// never (legacy rows), which the policy treats as due.
    fn email_interactive_proof_at(
        &self,
        email: &str,
    ) -> StoreResult<Option<chrono::DateTime<chrono::Utc>>>;

    // --- Warrant consent requests (agent spec §6, v0.4) ---

    /// Store a new pending warrant consent request
    fn create_warrant_request(&self, req: WarrantRequestRecord) -> StoreResult<()>;

    /// Look up a warrant request by its poll code
    fn get_warrant_request(&self, code: &str) -> StoreResult<Option<WarrantRequestRecord>>;

    /// List a user's open (pending, unexpired) warrant requests, for the
    /// consent page
    fn list_pending_warrant_requests(&self, user_id: UserId)
        -> StoreResult<Vec<WarrantRequestRecord>>;

    /// Resolve a pending request: approve with the signed warrant JWSs (one
    /// per grant, in grant order), or deny with `None`. Scoped to the owning
    /// user; errors with `WarrantRequestNotFound` if absent, another user's,
    /// or not pending.
    fn respond_warrant_request(
        &self,
        user_id: UserId,
        code: &str,
        warrants: Option<&[String]>,
    ) -> StoreResult<()>;

    /// Record a poll (rate-limiting input), returning the previous
    /// last_polled_at
    fn touch_warrant_poll(&self, code: &str) -> StoreResult<Option<chrono::DateTime<chrono::Utc>>>;

    /// Replace a pending request in place (record-request claim, spec §7.5).
    /// Keyed by `rec.code`; a missing row is `WarrantRequestNotFound`.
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
    fn list_warrants(&self, user_id: UserId) -> StoreResult<Vec<WarrantRecord>>;

    /// Remove a warrant record (the signed JWS an agent holds stays valid
    /// until expiry — this only forgets the registry row). Scoped to the
    /// owning user; errors with `WarrantRequestNotFound` if absent.
    fn delete_warrant(&self, user_id: UserId, warrant_id: u64) -> StoreResult<()>;

    /// Every warrant record whose status index is `idx`, across accounts
    /// (registry-api-v1 §5.7: a manager names its grant by the warrant, and
    /// the registry finds the record by the warrant's status ref).
    fn warrants_by_status_idx(&self, idx: u64) -> StoreResult<Vec<WarrantRecord>>;

    // --- Managed-agent registrations (registry-api-v1 §5.7) ---

    /// Store a registration unless one exists for its
    /// `(grantor, manager, agent)`; the stored row either way.
    fn insert_agent_registration(&self, rec: AgentRegistration) -> StoreResult<AgentRegistration>;

    fn get_agent_registration(
        &self,
        grantor: &str,
        manager: &str,
        agent: &str,
    ) -> StoreResult<Option<AgentRegistration>>;

    fn get_agent_registration_by_id(&self, id: u64) -> StoreResult<Option<AgentRegistration>>;

    /// The registrations under one (grantor, manager), oldest first.
    fn list_agent_registrations(&self, grantor: &str, manager: &str) -> StoreResult<Vec<AgentRegistration>>;

    /// Replace a registration's signed object (re-signed after a key
    /// rotation). `false` if there is no such row.
    fn set_agent_registration_jws(&self, id: u64, registration: &str) -> StoreResult<bool>;

    /// Replace a revoked registration with a new one for the same key: a
    /// new status ref, object and time. `false` if there is no such row.
    fn renew_agent_registration(&self, id: u64, status_uri: &str, status_idx: u64, registration: &str, registered_at: chrono::DateTime<chrono::Utc>) -> StoreResult<bool>;

    // --- Registry sessions (registry-api-v1 §4.5; bean 0c49 step 2) ---

    fn create_registry_session(&self, rec: RegistrySession) -> StoreResult<()>;
    fn get_registry_session(&self, token_hash: &str) -> StoreResult<Option<RegistrySession>>;
    fn delete_registry_session(&self, token_hash: &str) -> StoreResult<bool>;
    fn cleanup_expired_registry_sessions(&self) -> StoreResult<u64>;
    /// Delete every session of the account that lists `cert_id` as its ONLY
    /// member (§4.5: retiring a cert ends the sessions it is the last member
    /// of). Returns how many.

    // --- Login certs + login-page tokens (registry-api-v1 §4.2) ---

    /// Upsert on kid; returns the row id.
    fn insert_login_cert(&self, rec: LoginCert) -> StoreResult<u64>;
    fn list_login_certs(&self, user_id: UserId) -> StoreResult<Vec<LoginCert>>;
    fn get_login_cert_by_kid(&self, kid: &str) -> StoreResult<Option<LoginCert>>;
    /// Sticky. `false` when no such row on the account.
    fn revoke_login_cert(&self, user_id: UserId, id: u64) -> StoreResult<bool>;
    /// Delete the account's sessions whose only member is this login key.
    /// End every registry session bound to this login key.
    fn end_sessions_on_login_key(&self, user_id: UserId, id: u64) -> StoreResult<u64>;
    fn set_login_cert_holder(&self, user_id: UserId, id: u64, holder: &str) -> StoreResult<()>;
    fn set_login_cert_label(&self, user_id: UserId, id: u64, label: &str) -> StoreResult<bool>;
    /// Revoke every login key recorded with this holder; the ids revoked.
    fn revoke_login_certs_for_holder(&self, user_id: UserId, holder: &str) -> StoreResult<Vec<u64>>;
    fn create_login_token(&self, rec: LoginToken) -> StoreResult<()>;
    /// Take (delete) a login token; `None` when unknown.
    fn take_login_token(&self, token_hash: &str) -> StoreResult<Option<LoginToken>>;

    // --- Device approvals (registry-api-v1 §5.2.8, bean puo8) ---

    fn create_login_approval(&self, rec: LoginApproval) -> StoreResult<()>;
    fn get_login_approval(&self, id: &str) -> StoreResult<Option<LoginApproval>>;
    /// Open (unanswered, unexpired) approvals, oldest first.
    fn list_pending_login_approvals(&self, user_id: UserId) -> StoreResult<Vec<LoginApproval>>;
    fn resolve_login_approval(&self, id: &str, approved_by: Option<u64>, token: Option<&str>) -> StoreResult<()>;
    /// Hand out the token once.
    fn take_login_approval_token(&self, id: &str) -> StoreResult<Option<String>>;

    // --- Password recovery attempts (bean yz4y) ---

    fn create_recovery(&self, rec: RecoveryAttempt) -> StoreResult<()>;
    fn get_recovery(&self, id: &str) -> StoreResult<Option<RecoveryAttempt>>;
    fn set_recovery_proven(&self, id: &str, proven: &[String]) -> StoreResult<()>;
    fn delete_recovery(&self, id: &str) -> StoreResult<()>;

    // --- Account authentication policy (registry-api-v1 §4.2, bean noqd) ---

    /// The account's stored policy JSON, if any.
    fn get_account_policy(&self, user_id: UserId) -> StoreResult<Option<String>>;
    fn set_account_policy(&self, user_id: UserId, policy_json: &str) -> StoreResult<()>;

    // --- Public account ids (registry-api-v1 §3: opaque, ≥128 bits) ---

    /// The account's public id, minted on first use.
    fn account_public_id(&self, user_id: UserId) -> StoreResult<String>;
    fn user_for_public_id(&self, public_id: &str) -> StoreResult<Option<UserId>>;

    // --- Membership hold (registry-api-v1 §4.1 rule 3; bean 0c49 step 1) ---
    // Primitives only: the cascade itself is `crate::membership`.

    /// Mark a derived (agent) email row suspended / active.
    fn set_email_suspension(
        &self,
        email: &str,
        until: Option<(chrono::DateTime<Utc>, chrono::DateTime<Utc>)>,
    ) -> StoreResult<()>;
    /// Record that `rec.email` left `rec.user_id` and is on hold there.
    fn insert_suspended_identity(&self, rec: SuspendedIdentity) -> StoreResult<()>;
    fn get_suspended_identity(&self, user_id: UserId, email: &str) -> StoreResult<Option<SuspendedIdentity>>;
    fn list_suspended_identities(&self, user_id: UserId) -> StoreResult<Vec<SuspendedIdentity>>;
    /// Which accounts hold `email` suspended (usually 0–1).
    fn suspended_holders_of(&self, email: &str) -> StoreResult<Vec<SuspendedIdentity>>;
    fn delete_suspended_identity(&self, user_id: UserId, email: &str) -> StoreResult<bool>;
    /// Holds that ended before `now`.
    fn list_expired_holds(&self, now: chrono::DateTime<Utc>) -> StoreResult<Vec<SuspendedIdentity>>;
    /// Set a status bit BECAUSE OF a suspension, stamped `by` so a return
    /// can clear it; a bit already set (an explicit revoke) is left alone
    /// and not stamped. Returns whether this call set it.
    fn mark_status_suspended_idx(&self, idx: u64, by: &str) -> StoreResult<bool>;
    /// Clear every bit stamped `by`; returns how many.
    fn clear_status_suspended_by(&self, by: &str) -> StoreResult<u64>;
    fn delete_warrants_by_grantor(&self, user_id: UserId, grantor: &str) -> StoreResult<u64>;
    fn delete_device_cert(&self, user_id: UserId, cert_id: u64) -> StoreResult<()>;
    fn delete_warrant_requests_for_user(&self, user_id: UserId) -> StoreResult<u64>;

    // --- Status entries (egr7): the revocation bitmap's index space ---

    /// Get (or allocate) the status index for `(kind, subject)` — e.g.
    /// ("identity", email) or ("warrant", composite grant key). Stable across
    /// re-mints/reissues so one bit covers every outstanding credential.
    fn get_or_allocate_status(&self, kind: &str, subject: &str) -> StoreResult<u64>;

    /// Flip the revocation bit for `(kind, subject)`. Ok(false) if no entry.
    fn set_status_revoked(&self, kind: &str, subject: &str) -> StoreResult<bool>;

    /// Flip the revocation bit by index. Ok(false) if no entry.
    fn set_status_revoked_idx(&self, idx: u64) -> StoreResult<bool>;

    /// Clear the revocation bit by index (reactivate) — used when a subject is
    /// RE-authorized after a prior revoke (the status subject/index is stable, so
    /// a fresh grant must un-revoke the shared bit). Ok(false) if no entry.
    fn set_status_active_idx(&self, idx: u64) -> StoreResult<bool>;

    /// Whether an index is revoked (issuer-local authoritative check)
    fn is_status_revoked_idx(&self, idx: u64) -> StoreResult<bool>;

    /// All revoked indices plus the current max index (bitmap capacity)
    fn revoked_status_indices(&self) -> StoreResult<(Vec<u64>, u64)>;

    // --- Device certs (DC Phase 3/4): durable, revocable IdP-signed certs ---

    /// Persist an issued device/config cert (upsert on its pubkey). Returns
    /// the row id.
    fn insert_device_cert(&self, rec: DeviceCertRecord) -> StoreResult<u64>;

    /// Look up a device cert by its public key (base64)
    fn get_device_cert_by_pubkey(&self, pubkey: &str) -> StoreResult<Option<DeviceCertRecord>>;

    /// List a user's device certs (active and revoked)
    fn list_device_certs(&self, user_id: UserId) -> StoreResult<Vec<DeviceCertRecord>>;

    /// Soft-revoke a device cert. Scoped to the owning user; errors with
    /// `DeviceCertNotFound` if it doesn't exist or belongs to someone else.
    fn revoke_device_cert(&self, user_id: UserId, cert_id: u64) -> StoreResult<()>;

    /// Revoke every active device cert `user_id` holds naming `email` — flips
    /// each cert's status bit (killing the access certs derived from it) and
    /// stamps `revoked_at`. Called when the address TRANSFERS to another
    /// account (hg2j): a transfer is a change of holder, so the previous
    /// holder's cached certs must stop minting and signing in as the departed
    /// address. Returns the number of rows revoked.
    fn revoke_user_certs_for_email(&self, user_id: UserId, email: &str) -> StoreResult<u64>;

    /// Revoke every active cert `user_id` holds naming `email` whose recorded
    /// issuance class differs from `current_class` — the exact swap set for a
    /// provenance change (x5c3): authentication AND config certs, across all
    /// the user's browsers, rows stamped and status bits flipped. Certs
    /// already issued under the current class are untouched. Returns the
    /// number of rows revoked.
    fn revoke_user_stale_class_certs(
        &self,
        user_id: UserId,
        email: &str,
        current_class: &str,
    ) -> StoreResult<u64>;

    /// Forget a holder: delete the user's device-cert rows carrying this
    /// holder id (revocation bits are the CALLER's job first — deletion alone
    /// does not invalidate live certs) plus its label. Returns the number of
    /// cert rows removed. A holder id is baked into its signed certs, so
    /// "removing a device" = revoke + forget; the device can always sign in
    /// again, which simply records a fresh entry.
    fn forget_holder(&self, user_id: UserId, holder: &str) -> StoreResult<u64>;

    // --- Holder moves (account-driven re-organization) ---




    // --- Holder namespaces (holder-authorization model) ---

    /// Return the stored random prefix for this user's namespace `name`
    /// (`browsers` / `agents` / `services` / …), creating the namespace with a
    /// fresh random prefix on first use. The prefix is persisted (not derived)
    /// so a future re-categorize can rotate it. Every holder the broker assigns
    /// under this namespace is `<prefix>.<random>`.
    fn get_or_create_namespace(&self, user_id: UserId, name: &str) -> StoreResult<String>;

    /// Adopt `new_prefix` as the namespace's prefix — but only while the
    /// namespace is UNUSED (no recorded device-cert holder carries its current
    /// prefix). Covers the cold first sign-in, where the cert was issued before
    /// a session existed to hand out the account prefix: the account-creating
    /// login adopts the cert's prefix so the holder lands in `browsers` instead
    /// of orphaning. Returns whether the namespace now uses `new_prefix`.
    fn adopt_namespace_prefix(
        &self,
        user_id: UserId,
        name: &str,
        new_prefix: &str,
    ) -> StoreResult<bool>;

    /// List this user's namespaces (name, stored prefix, friendly label).
    fn list_namespaces(&self, user_id: UserId) -> StoreResult<Vec<Namespace>>;

    /// Rename a namespace's friendly label (leaves the opaque prefix untouched,
    /// so existing holders + `<prefix>.*` warrants keep matching).
    fn set_namespace_label(&self, user_id: UserId, name: &str, label: &str) -> StoreResult<()>;

    /// Create a namespace with a fresh random prefix. No-op/`Ok` if it exists.
    fn create_namespace(&self, user_id: UserId, name: &str, label: &str) -> StoreResult<()>;

    /// Delete a namespace. Refused (`PolicyRefused`) if any of this user's
    /// device-cert holders still live under its prefix (block non-empty).
    fn delete_namespace(&self, user_id: UserId, name: &str) -> StoreResult<()>;

    /// Set the friendly label for one opaque holder id (the logical-slot name,
    /// e.g. "Main Laptop"). Upserts.
    fn set_holder_label(&self, user_id: UserId, holder_id: &str, label: &str) -> StoreResult<()>;

    /// This user's holder-id → friendly-label map (holders without a row are
    /// simply absent; the caller supplies a default).
    fn get_holder_labels(&self, user_id: UserId) -> StoreResult<HashMap<String, String>>;

    // --- Hosted-primary tenants (bean g5qt) ---

    /// Create a tenant in `PendingDns` with a freshly generated custodial
    /// keypair (public b64url, private sealed by `crate::tenant_keys`).
    /// `owner_user_id` is the onboarding account (retains console access);
    /// `created_by` is the admin-of-record identity. Errors with
    /// `TenantExists` if the domain already has a tenant row.
    fn create_tenant(
        &self,
        domain: &str,
        public_key: &str,
        private_key_sealed: &str,
        owner_user_id: Option<UserId>,
        created_by: &str,
    ) -> StoreResult<Tenant>;

    /// Revoke every broker-issued device cert (and, via the shared status
    /// bit, the access certs derived from it) for identities at `domain`.
    /// Flips each cert's revocation bit in the broker's own status list and
    /// stamps `revoked_at`. Used when a domain that browserid already knew is
    /// verified as a tenant, so prior fallback credentials stop working.
    /// Returns the number of device-cert rows revoked. Certs issued by the
    /// domain's previous external IdP are not in this registry and are not
    /// affected (the DNS key change retires those).
    fn revoke_domain_device_certs(&self, domain: &str) -> StoreResult<u64>;

    /// The sweep for a domain whose addresses are now proved another way
    /// (fallback-idp-api-v1 §3.2): revoke every active cert `issuer` (this
    /// broker) issued for an identity at `domain`, except those issued under
    /// `keep_class`. `None` keeps nothing: the domain now has its own issuer
    /// and the broker no longer speaks for it. Certs other issuers signed
    /// are recorded here too and are never touched. Returns the rows revoked.
    fn revoke_domain_stale_certs(&self, domain: &str, issuer: &str, keep_class: Option<&str>) -> StoreResult<u64>;

    /// Look up a tenant by domain (exact, lowercase).
    fn get_tenant(&self, domain: &str) -> StoreResult<Option<Tenant>>;

    /// Tenants this identity onboarded or administers.
    fn list_tenants_for(&self, identity: &str) -> StoreResult<Vec<Tenant>>;

    /// Flip a tenant's status. Activation (→`Active`) stamps `activated_at`
    /// once and seats `created_by` as the first admin.
    fn set_tenant_status(&self, domain: &str, status: TenantStatus) -> StoreResult<()>;

    /// Save the tenant's managed-identity policy (spec §4.7).
    fn set_tenant_management(&self, domain: &str, policy: &ManagementPolicy) -> StoreResult<()>;

    /// Whether the deployment's staging broker may be handed this tenant's certs.
    fn set_tenant_allow_staging(&self, domain: &str, allow: bool) -> StoreResult<()>;

    /// Revoke EVERY credential on the tenant's status list (device, config,
    /// and access certs alike) — the enable-management transition: everyone
    /// re-logs in and comes back with marked certs. Returns bits set.
    fn tenant_status_revoke_all(&self, tenant_id: u64) -> StoreResult<u64>;

    /// Revoke one slot on a tenant's status list by INDEX (the registry rows
    /// carry (status_uri, idx); forget/remove routes revocation to the right
    /// authority — bean pbzn).
    fn tenant_status_revoke_idx(&self, tenant_id: u64, idx: u64) -> StoreResult<bool>;

    /// Delete a tenant and everything scoped to it — admins, roster, status
    /// index space. The tenant's certs (signed under a key that now vanishes)
    /// die once the DNS record is removed or re-onboarded; this only forgets
    /// the broker-side rows so the domain can be onboarded fresh. No-op if the
    /// domain has no tenant.
    fn delete_tenant(&self, domain: &str) -> StoreResult<()>;

    /// Whether `identity` administers `domain`'s tenant.
    fn is_tenant_admin(&self, domain: &str, identity: &str) -> StoreResult<bool>;

    /// Add an admin identity to a tenant (idempotent).
    fn add_tenant_admin(&self, domain: &str, identity: &str, added_by: &str) -> StoreResult<()>;

    /// Remove an admin identity from a tenant. Ok(false) if it wasn't one.
    /// Policy (self-removal, last-admin floor) is the ROUTE's job — the store
    /// just forgets the row.
    fn remove_tenant_admin(&self, domain: &str, identity: &str) -> StoreResult<bool>;

    /// List a tenant's admin identities.
    fn list_tenant_admins(&self, domain: &str) -> StoreResult<Vec<String>>;

    /// Create a roster entry (admin-set bcrypt hash). `must_change` forces a
    /// password change on the user's first interactive login — set when an
    /// admin provisions someone else with a temporary password, cleared when
    /// the eventual user chose the password themselves (onboarding). Errors
    /// with `RosterEntryExists` for a duplicate local part.
    fn create_roster_entry(
        &self,
        tenant_id: u64,
        local_part: &str,
        password_hash: &str,
        must_change: bool,
        created_by: &str,
    ) -> StoreResult<()>;

    /// Make `local_part` a service with these keys, or replace the keys of
    /// one that is. Answers what it was before, if it was a service.
    /// `RosterEntryExists` if the name is a person's.
    fn put_roster_service(
        &self,
        tenant_id: u64,
        local_part: &str,
        service: &RosterService,
        created_by: &str,
    ) -> StoreResult<Option<RosterService>>;

    /// Look up one roster entry.
    fn get_roster_entry(&self, tenant_id: u64, local_part: &str) -> StoreResult<Option<RosterEntry>>;

    /// All roster entries for a tenant.
    fn list_roster(&self, tenant_id: u64) -> StoreResult<Vec<RosterEntry>>;

    /// Enable/disable a roster entry. Ok(false) if absent.
    fn set_roster_state(&self, tenant_id: u64, local_part: &str, state: RosterState) -> StoreResult<bool>;

    /// Admin password reset: new hash + `must_change_password` back on.
    /// The user's own change (`must_change` false) also lands here.
    fn set_roster_password(
        &self,
        tenant_id: u64,
        local_part: &str,
        password_hash: &str,
        must_change: bool,
    ) -> StoreResult<bool>;

    /// Stamp a successful interactive login.
    fn touch_roster_login(&self, tenant_id: u64, local_part: &str) -> StoreResult<()>;

    // --- Tenant status lists: per-tenant revocation index space ---

    /// Get (or allocate, starting at 1) the status index for `subject` on
    /// this tenant's list. Index 0 is never allocated (list sentinel).
    fn tenant_status_allocate(&self, tenant_id: u64, subject: &str) -> StoreResult<u64>;

    /// Flip the revocation bit for a subject on the tenant's list.
    fn tenant_status_revoke(&self, tenant_id: u64, subject: &str) -> StoreResult<bool>;

    /// Whether a tenant-list index is revoked.
    fn tenant_status_is_revoked(&self, tenant_id: u64, idx: u64) -> StoreResult<bool>;

    /// Revoked indices + max index for building the tenant's signed list.
    fn tenant_status_snapshot(&self, tenant_id: u64) -> StoreResult<(Vec<u64>, u64)>;
}

/// Trait for session storage
pub trait SessionStore: Send + Sync {
    /// Create a new session for a user. Every caller must state how the
    /// session was established (browserid-ng-ca29): `Full` only when the
    /// account password was presented, `Lightweight` for E1/E2 proofs
    /// (primary presentation, bridge claim, emailed code).
    ///
    /// `proved_emails`: the identities this session proved (bean 160l) —
    /// what an unadmitted session may do issuer-role work for.
    fn create(
        &self,
        user_id: UserId,
        level: SessionLevel,
        proved_emails: Vec<String>,
    ) -> StoreResult<Session>;

    /// Get a session by ID
    fn get(&self, session_id: &SessionId) -> StoreResult<Option<Session>>;

    /// Record one more identity this session proved (a claim or
    /// presentation under a live session). Idempotent.
    fn add_proved_email(&self, session_id: &SessionId, email: &str) -> StoreResult<()>;

    /// Bind the session to a registry login key (admission, bean 160l).
    fn bind_login_key(&self, session_id: &SessionId, login_key_id: u64) -> StoreResult<()>;

    /// Unbind every session of the account bound to this login key (the key
    /// was revoked); returns how many. The sessions stay, as identity
    /// sessions.
    fn unbind_login_key(&self, user_id: UserId, login_key_id: u64) -> StoreResult<u64>;

    /// Delete a session
    fn delete(&self, session_id: &SessionId) -> StoreResult<()>;

    /// Delete **all** sessions for a user; returns the number removed. Used to
    /// evict every live session on a credential change (password update/reset),
    /// so recovering an account also cuts off an attacker's session (audit H2).
    fn delete_by_user(&self, user_id: UserId) -> StoreResult<u64>;
}
