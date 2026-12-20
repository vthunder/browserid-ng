//! Glue between the broker and the extracted `browserid-registrar` component
//! (1pnf). The broker runs IdP + registrar in one process: its stores back
//! both roles (one sqlite schema), and its sessions authenticate the
//! registrar's browser surface.
//!
//! `RegistrarStore` is implemented by delegating to the broker's `UserStore`
//! methods — same tables, converting the id/error types at the boundary. A
//! self-hosting IdP (e.g. mingo-idp) implements `RegistrarStore` directly
//! instead.

use std::sync::Arc;

use browserid_registrar::host::{AgentIdentity, AuthedUser, KnownAgent, MintVerdict, RegistrarHost};
use browserid_registrar::models as reg;
use browserid_registrar::{RegistrarError, RegistrarStore};
use tower_cookies::Cookies;

use crate::error::BrokerError;
use crate::store::{EmailType, SessionStore, UserId, UserStore};

fn to_reg_err(e: BrokerError) -> RegistrarError {
    match e {
        BrokerError::WarrantRequestNotFound => RegistrarError::WarrantRequestNotFound,
        BrokerError::DeviceCertNotFound => RegistrarError::DeviceCertNotFound,
        BrokerError::NotAuthenticated => RegistrarError::NotAuthenticated,
        BrokerError::ValidationError(m) => RegistrarError::ValidationError(m),
        BrokerError::PolicyRefused(m) => RegistrarError::PolicyRefused(m),
        other => RegistrarError::Internal(other.to_string()),
    }
}

fn to_reg_grant(g: crate::store::WarrantGrantItem) -> reg::WarrantGrantItem {
    reg::WarrantGrantItem {
        audience: g.audience,
        scopes: g.scopes,
        status_idx: g.status_idx,
        grantee: g.grantee,
    }
}

fn from_reg_grant(g: reg::WarrantGrantItem) -> crate::store::WarrantGrantItem {
    crate::store::WarrantGrantItem {
        audience: g.audience,
        scopes: g.scopes,
        status_idx: g.status_idx,
        grantee: g.grantee,
    }
}

fn to_reg_status(s: crate::store::WarrantRequestStatus) -> reg::WarrantRequestStatus {
    match s {
        crate::store::WarrantRequestStatus::Pending => reg::WarrantRequestStatus::Pending,
        crate::store::WarrantRequestStatus::Approved => reg::WarrantRequestStatus::Approved,
        crate::store::WarrantRequestStatus::Denied => reg::WarrantRequestStatus::Denied,
    }
}

fn from_reg_status(s: reg::WarrantRequestStatus) -> crate::store::WarrantRequestStatus {
    match s {
        reg::WarrantRequestStatus::Pending => crate::store::WarrantRequestStatus::Pending,
        reg::WarrantRequestStatus::Approved => crate::store::WarrantRequestStatus::Approved,
        reg::WarrantRequestStatus::Denied => crate::store::WarrantRequestStatus::Denied,
    }
}

fn to_reg_request(r: crate::store::WarrantRequestRecord) -> reg::WarrantRequestRecord {
    reg::WarrantRequestRecord {
        code: r.code,
        kind: reg::RequestKind::from_str(&r.kind).unwrap_or(reg::RequestKind::Agent),
        meta: r.meta.as_deref().and_then(|m| serde_json::from_str(m).ok()),
        user_id: r.user_id.0,
        delegator_email: r.delegator_email,
        agent_email: r.agent_email,
        holder: r.holder,
        label: r.label,
        grantor: r.grantor,
        message: r.message,
        grants: r.grants.into_iter().map(to_reg_grant).collect(),
        status: to_reg_status(r.status),
        warrants: r.warrants,
        external: r.external,
        return_url: r.return_url,
        created_at: r.created_at,
        expires_at: r.expires_at,
        last_polled_at: r.last_polled_at,
    }
}

fn from_reg_request(r: reg::WarrantRequestRecord) -> crate::store::WarrantRequestRecord {
    crate::store::WarrantRequestRecord {
        code: r.code,
        kind: r.kind.as_str().to_string(),
        meta: r.meta.as_ref().and_then(|m| serde_json::to_string(m).ok()),
        user_id: UserId(r.user_id),
        delegator_email: r.delegator_email,
        agent_email: r.agent_email,
        holder: r.holder,
        label: r.label,
        grantor: r.grantor,
        message: r.message,
        grants: r.grants.into_iter().map(from_reg_grant).collect(),
        status: from_reg_status(r.status),
        warrants: r.warrants,
        external: r.external,
        return_url: r.return_url,
        created_at: r.created_at,
        expires_at: r.expires_at,
        last_polled_at: r.last_polled_at,
    }
}

fn to_reg_warrant(w: crate::store::WarrantRecord) -> reg::WarrantRecord {
    reg::WarrantRecord {
        id: w.id,
        user_id: w.user_id.0,
        delegator_email: w.delegator_email,
        agent_email: w.agent_email,
        audience: w.audience,
        scopes: w.scopes,
        warrant: w.warrant,
        status_idx: w.status_idx,
        holder: w.holder,
        config_cert: w.config_cert,
        binding_id: w.binding_id,
        signed_at: w.signed_at,
        expires_at: w.expires_at,
    }
}

fn from_reg_warrant(w: reg::WarrantRecord) -> crate::store::WarrantRecord {
    crate::store::WarrantRecord {
        id: w.id,
        user_id: UserId(w.user_id),
        delegator_email: w.delegator_email,
        agent_email: w.agent_email,
        audience: w.audience,
        scopes: w.scopes,
        warrant: w.warrant,
        status_idx: w.status_idx,
        holder: w.holder,
        config_cert: w.config_cert,
        binding_id: w.binding_id,
        signed_at: w.signed_at,
        expires_at: w.expires_at,
    }
}

fn to_reg_agent_registration(r: crate::store::AgentRegistration) -> reg::AgentRegistrationRecord {
    reg::AgentRegistrationRecord {
        id: r.id,
        grantor: r.grantor,
        manager: r.manager,
        agent: r.agent,
        status_uri: r.status_uri,
        status_idx: r.status_idx,
        registration: r.registration,
        registered_at: r.registered_at,
    }
}

fn to_reg_login_cert(c: crate::store::LoginCert) -> reg::LoginCertRecord {
    reg::LoginCertRecord {
        id: c.id,
        user_id: c.user_id.0,
        kid: c.kid,
        pubkey: c.pubkey,
        label: c.label,
        holder: c.holder,
        cert: c.cert,
        issued_at: c.issued_at,
        expires_at: c.expires_at,
        revoked_at: c.revoked_at,
        status_idx: c.status_idx,
        enrolled_by: c.enrolled_by,
        enrolled_with: c.enrolled_with,
    }
}

fn to_reg_approval(a: crate::store::LoginApproval) -> reg::ApprovalRecord {
    reg::ApprovalRecord {
        id: a.id, user_id: a.user_id.0, code: a.code, label: a.label,
        created_at: a.created_at, expires_at: a.expires_at,
        approved_by: a.approved_by, denied: a.denied, token: a.token,
    }
}

fn to_reg_device_cert(c: crate::store::DeviceCertRecord) -> reg::DeviceCertRecord {
    reg::DeviceCertRecord {
        id: c.id,
        user_id: c.user_id.0,
        identities: c.identities,
        purpose: c.purpose,
        holder: c.holder,
        pubkey: c.pubkey,
        iss: c.iss,
        issued_at: c.issued_at,
        expires_at: c.expires_at,
        revoked_at: c.revoked_at,
        status_uri: c.status_uri,
        status_idx: c.status_idx,
        login_key_id: c.login_key_id,
    }
}

/// The proof class a cert for `identity` is issued under right now: the
/// proof of the account's record for it, or, for an agent identity, of the
/// address it rides on. The registry row must say what the cert says
/// (`/device/issue` stamps the same value): the sweep for a domain whose
/// addresses are now proved another way revokes by this column.
fn issued_class<U: UserStore>(store: &U, user_id: UserId, identity: &str) -> &'static str {
    let emails = store.list_emails(user_id).unwrap_or_default();
    let find = |addr: &str| emails.iter().find(|e| e.email.eq_ignore_ascii_case(addr));
    let Some(rec) = find(identity) else { return "smtp" };
    if rec.email_type != crate::store::EmailType::Agent {
        return rec.proof.as_str();
    }
    let parent = rec.parent_email.clone().or_else(|| {
        let (local, domain) = browserid_core::identity::email_parts(&rec.email)?;
        Some(format!("{}@{}", local.split('+').next()?, domain))
    });
    parent.and_then(|p| find(&p).map(|r| r.proof.as_str())).unwrap_or("smtp")
}

fn from_reg_device_cert(c: reg::DeviceCertRecord, prov: &str) -> crate::store::DeviceCertRecord {
    crate::store::DeviceCertRecord {
        id: c.id,
        user_id: UserId(c.user_id),
        identities: c.identities,
        purpose: c.purpose,
        holder: c.holder,
        pubkey: c.pubkey,
        iss: c.iss,
        issued_at: c.issued_at,
        expires_at: c.expires_at,
        revoked_at: c.revoked_at,
        status_uri: c.status_uri,
        status_idx: c.status_idx,
        prov: prov.to_string(),
        login_key_id: c.login_key_id,
    }
}

/// Adapts any broker `UserStore` into the registrar's store.
pub struct BrokerRegistrarStore<U, S> {
    pub user_store: Arc<U>,
    /// The cookie sessions: a revoked login key also un-admits the cookie
    /// sessions bound to it (bean 160l).
    pub session_store: Arc<S>,
}

impl<U: UserStore, S: SessionStore> RegistrarStore for BrokerRegistrarStore<U, S> {
    fn create_warrant_request(&self, req: reg::WarrantRequestRecord) -> Result<(), RegistrarError> {
        UserStore::create_warrant_request(self.user_store.as_ref(), from_reg_request(req))
            .map_err(to_reg_err)
    }

    fn get_warrant_request(
        &self,
        code: &str,
    ) -> Result<Option<reg::WarrantRequestRecord>, RegistrarError> {
        UserStore::get_warrant_request(self.user_store.as_ref(), code)
            .map(|o| o.map(to_reg_request))
            .map_err(to_reg_err)
    }

    fn list_pending_warrant_requests(
        &self,
        user_id: u64,
    ) -> Result<Vec<reg::WarrantRequestRecord>, RegistrarError> {
        UserStore::list_pending_warrant_requests(self.user_store.as_ref(), UserId(user_id))
            .map(|v| v.into_iter().map(to_reg_request).collect())
            .map_err(to_reg_err)
    }

    fn respond_warrant_request(
        &self,
        user_id: u64,
        code: &str,
        warrants: Option<&[String]>,
    ) -> Result<(), RegistrarError> {
        UserStore::respond_warrant_request(self.user_store.as_ref(), UserId(user_id), code, warrants)
            .map_err(to_reg_err)
    }

    fn touch_warrant_poll(
        &self,
        code: &str,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, RegistrarError> {
        UserStore::touch_warrant_poll(self.user_store.as_ref(), code).map_err(to_reg_err)
    }

    fn update_warrant_request(&self, rec: &reg::WarrantRequestRecord) -> Result<(), RegistrarError> {
        UserStore::update_warrant_request(self.user_store.as_ref(), &from_reg_request(rec.clone()))
            .map_err(to_reg_err)
    }

    fn delete_warrant_request(&self, code: &str) -> Result<(), RegistrarError> {
        UserStore::delete_warrant_request(self.user_store.as_ref(), code).map_err(to_reg_err)
    }

    fn cleanup_expired_warrant_requests(&self) -> Result<u64, RegistrarError> {
        UserStore::cleanup_expired_warrant_requests(self.user_store.as_ref()).map_err(to_reg_err)
    }

    fn upsert_warrant(&self, record: reg::WarrantRecord) -> Result<(), RegistrarError> {
        UserStore::upsert_warrant(self.user_store.as_ref(), from_reg_warrant(record))
            .map_err(to_reg_err)
    }

    fn list_warrants(&self, user_id: u64) -> Result<Vec<reg::WarrantRecord>, RegistrarError> {
        UserStore::list_warrants(self.user_store.as_ref(), UserId(user_id))
            .map(|v| v.into_iter().map(to_reg_warrant).collect())
            .map_err(to_reg_err)
    }

    fn delete_warrant(&self, user_id: u64, warrant_id: u64) -> Result<(), RegistrarError> {
        UserStore::delete_warrant(self.user_store.as_ref(), UserId(user_id), warrant_id)
            .map_err(to_reg_err)
    }

    fn warrants_by_status_idx(&self, idx: u64) -> Result<Vec<reg::WarrantRecord>, RegistrarError> {
        UserStore::warrants_by_status_idx(self.user_store.as_ref(), idx)
            .map(|v| v.into_iter().map(to_reg_warrant).collect())
            .map_err(to_reg_err)
    }

    fn insert_agent_registration(
        &self,
        rec: reg::AgentRegistrationRecord,
    ) -> Result<reg::AgentRegistrationRecord, RegistrarError> {
        self.user_store
            .insert_agent_registration(crate::store::AgentRegistration {
                id: rec.id,
                grantor: rec.grantor,
                manager: rec.manager,
                agent: rec.agent,
                status_uri: rec.status_uri,
                status_idx: rec.status_idx,
                registration: rec.registration,
                registered_at: rec.registered_at,
            })
            .map(to_reg_agent_registration)
            .map_err(to_reg_err)
    }

    fn get_agent_registration(
        &self,
        grantor: &str,
        manager: &str,
        agent: &str,
    ) -> Result<Option<reg::AgentRegistrationRecord>, RegistrarError> {
        self.user_store
            .get_agent_registration(grantor, manager, agent)
            .map(|o| o.map(to_reg_agent_registration))
            .map_err(to_reg_err)
    }

    fn get_agent_registration_by_id(&self, id: u64) -> Result<Option<reg::AgentRegistrationRecord>, RegistrarError> {
        self.user_store
            .get_agent_registration_by_id(id)
            .map(|o| o.map(to_reg_agent_registration))
            .map_err(to_reg_err)
    }

    fn list_agent_registrations(
        &self,
        grantor: &str,
        manager: &str,
    ) -> Result<Vec<reg::AgentRegistrationRecord>, RegistrarError> {
        self.user_store
            .list_agent_registrations(grantor, manager)
            .map(|v| v.into_iter().map(to_reg_agent_registration).collect())
            .map_err(to_reg_err)
    }

    fn set_agent_registration_jws(&self, id: u64, registration: &str) -> Result<bool, RegistrarError> {
        self.user_store.set_agent_registration_jws(id, registration).map_err(to_reg_err)
    }

    fn renew_agent_registration(&self, id: u64, status_uri: &str, status_idx: u64, registration: &str, registered_at: chrono::DateTime<chrono::Utc>) -> Result<bool, RegistrarError> {
        self.user_store.renew_agent_registration(id, status_uri, status_idx, registration, registered_at).map_err(to_reg_err)
    }

    fn create_session(&self, rec: reg::SessionRecord) -> Result<(), RegistrarError> {
        self.user_store
            .create_registry_session(crate::store::RegistrySession {
                token_hash: rec.token_hash,
                user_id: UserId(rec.user_id),
                member_cert_ids: Vec::new(),
                login_key_id: rec.login_key_id,
                created_at: rec.created_at,
                expires_at: rec.expires_at,
            })
            .map_err(to_reg_err)
    }

    fn get_session(&self, token_hash: &str) -> Result<Option<reg::SessionRecord>, RegistrarError> {
        Ok(self
            .user_store
            .get_registry_session(token_hash)
            .map_err(to_reg_err)?
            .map(|r| reg::SessionRecord {
                token_hash: r.token_hash,
                user_id: r.user_id.0,
                login_key_id: r.login_key_id,
                created_at: r.created_at,
                expires_at: r.expires_at,
            }))
    }

    fn delete_session(&self, token_hash: &str) -> Result<bool, RegistrarError> {
        self.user_store.delete_registry_session(token_hash).map_err(to_reg_err)
    }

    fn cleanup_expired_sessions(&self) -> Result<u64, RegistrarError> {
        self.user_store.cleanup_expired_registry_sessions().map_err(to_reg_err)
    }

    fn insert_login_cert(&self, rec: reg::LoginCertRecord) -> Result<u64, RegistrarError> {
        self.user_store
            .insert_login_cert(crate::store::LoginCert {
                id: rec.id,
                user_id: UserId(rec.user_id),
                kid: rec.kid,
                pubkey: rec.pubkey,
                label: rec.label,
                holder: rec.holder,
                cert: rec.cert,
                issued_at: rec.issued_at,
                expires_at: rec.expires_at,
                revoked_at: rec.revoked_at,
                status_idx: rec.status_idx,
                enrolled_by: rec.enrolled_by,
                enrolled_with: rec.enrolled_with,
            })
            .map_err(to_reg_err)
    }

    fn list_login_certs(&self, user_id: u64) -> Result<Vec<reg::LoginCertRecord>, RegistrarError> {
        Ok(self
            .user_store
            .list_login_certs(UserId(user_id))
            .map_err(to_reg_err)?
            .into_iter()
            .map(to_reg_login_cert)
            .collect())
    }

    fn get_login_cert_by_kid(&self, kid: &str) -> Result<Option<reg::LoginCertRecord>, RegistrarError> {
        Ok(self.user_store.get_login_cert_by_kid(kid).map_err(to_reg_err)?.map(to_reg_login_cert))
    }

    fn revoke_login_cert(&self, user_id: u64, id: u64) -> Result<bool, RegistrarError> {
        self.user_store.revoke_login_cert(UserId(user_id), id).map_err(to_reg_err)
    }

    fn end_sessions_on_login_key(&self, user_id: u64, id: u64) -> Result<u64, RegistrarError> {
        // The cookie sessions this key admitted fall back to identity
        // sessions (bean 160l); the registry sessions end.
        self.session_store.unbind_login_key(UserId(user_id), id).map_err(to_reg_err)?;
        self.user_store.end_sessions_on_login_key(UserId(user_id), id).map_err(to_reg_err)
    }

    fn set_login_cert_label(&self, user_id: u64, id: u64, label: &str) -> Result<bool, RegistrarError> {
        self.user_store.set_login_cert_label(UserId(user_id), id, label).map_err(to_reg_err)
    }

    fn set_login_cert_holder(&self, user_id: u64, id: u64, holder: &str) -> Result<(), RegistrarError> {
        self.user_store.set_login_cert_holder(UserId(user_id), id, holder).map_err(to_reg_err)
    }

    fn revoke_login_certs_for_holder(&self, user_id: u64, holder: &str) -> Result<Vec<u64>, RegistrarError> {
        self.user_store.revoke_login_certs_for_holder(UserId(user_id), holder).map_err(to_reg_err)
    }

    fn take_login_token(&self, token_hash: &str) -> Result<Option<reg::LoginTokenRecord>, RegistrarError> {
        Ok(self
            .user_store
            .take_login_token(token_hash)
            .map_err(to_reg_err)?
            .filter(|t| t.expires_at > chrono::Utc::now())
            .map(|t| reg::LoginTokenRecord { user_id: t.user_id.0, method: t.method, detail: t.detail }))
    }

    fn create_login_token(&self, user_id: u64, method: &str, detail: Option<&str>) -> Result<String, RegistrarError> {
        crate::account_auth::mint_login_token(
            self.user_store.as_ref(),
            UserId(user_id),
            &crate::account_auth::Outcome { met: true, method: method.to_string(), detail: detail.map(str::to_string) },
        )
        .map_err(to_reg_err)
    }

    fn create_approval(&self, rec: reg::ApprovalRecord) -> Result<(), RegistrarError> {
        self.user_store
            .create_login_approval(crate::store::LoginApproval {
                id: rec.id, user_id: UserId(rec.user_id), code: rec.code, label: rec.label,
                created_at: rec.created_at, expires_at: rec.expires_at,
                approved_by: rec.approved_by, denied: rec.denied, token: rec.token,
            })
            .map_err(to_reg_err)
    }

    fn get_approval(&self, id: &str) -> Result<Option<reg::ApprovalRecord>, RegistrarError> {
        Ok(self.user_store.get_login_approval(id).map_err(to_reg_err)?.map(to_reg_approval))
    }

    fn list_pending_approvals(&self, user_id: u64) -> Result<Vec<reg::ApprovalRecord>, RegistrarError> {
        Ok(self.user_store.list_pending_login_approvals(UserId(user_id)).map_err(to_reg_err)?.into_iter().map(to_reg_approval).collect())
    }

    fn resolve_approval(&self, id: &str, approved_by: Option<u64>, token: Option<&str>) -> Result<(), RegistrarError> {
        self.user_store.resolve_login_approval(id, approved_by, token).map_err(to_reg_err)
    }

    fn take_approval_token(&self, id: &str) -> Result<Option<String>, RegistrarError> {
        self.user_store.take_login_approval_token(id).map_err(to_reg_err)
    }

    fn get_account_policy(&self, user_id: u64) -> Result<Option<String>, RegistrarError> {
        self.user_store.get_account_policy(UserId(user_id)).map_err(to_reg_err)
    }

    fn set_account_policy(&self, user_id: u64, policy_json: &str) -> Result<(), RegistrarError> {
        self.user_store.set_account_policy(UserId(user_id), policy_json).map_err(to_reg_err)
    }

    fn get_or_allocate_status(&self, kind: &str, subject: &str) -> Result<u64, RegistrarError> {
        UserStore::get_or_allocate_status(self.user_store.as_ref(), kind, subject)
            .map_err(to_reg_err)
    }

    fn get_or_create_namespace(&self, user_id: u64, name: &str) -> Result<String, RegistrarError> {
        UserStore::get_or_create_namespace(self.user_store.as_ref(), UserId(user_id), name)
            .map_err(to_reg_err)
    }

    fn adopt_namespace_prefix(&self, user_id: u64, name: &str, new_prefix: &str) -> Result<bool, RegistrarError> {
        UserStore::adopt_namespace_prefix(self.user_store.as_ref(), UserId(user_id), name, new_prefix)
            .map_err(to_reg_err)
    }

    fn set_status_revoked(&self, kind: &str, subject: &str) -> Result<bool, RegistrarError> {
        UserStore::set_status_revoked(self.user_store.as_ref(), kind, subject).map_err(to_reg_err)
    }

    fn set_status_revoked_idx(&self, idx: u64) -> Result<bool, RegistrarError> {
        UserStore::set_status_revoked_idx(self.user_store.as_ref(), idx).map_err(to_reg_err)
    }

    fn set_status_active_idx(&self, idx: u64) -> Result<bool, RegistrarError> {
        UserStore::set_status_active_idx(self.user_store.as_ref(), idx).map_err(to_reg_err)
    }

    fn is_status_revoked_idx(&self, idx: u64) -> Result<bool, RegistrarError> {
        UserStore::is_status_revoked_idx(self.user_store.as_ref(), idx).map_err(to_reg_err)
    }

    fn revoked_status_indices(&self) -> Result<(Vec<u64>, u64), RegistrarError> {
        UserStore::revoked_status_indices(self.user_store.as_ref()).map_err(to_reg_err)
    }

    fn insert_device_cert(&self, rec: reg::DeviceCertRecord) -> Result<u64, RegistrarError> {
        let prov = rec
            .identities
            .first()
            .map(|i| issued_class(self.user_store.as_ref(), UserId(rec.user_id), i))
            .unwrap_or("smtp");
        UserStore::insert_device_cert(self.user_store.as_ref(), from_reg_device_cert(rec, prov))
            .map_err(to_reg_err)
    }

    fn get_device_cert_by_pubkey(
        &self,
        pubkey: &str,
    ) -> Result<Option<reg::DeviceCertRecord>, RegistrarError> {
        UserStore::get_device_cert_by_pubkey(self.user_store.as_ref(), pubkey)
            .map(|o| o.map(to_reg_device_cert))
            .map_err(to_reg_err)
    }

    fn list_device_certs(&self, user_id: u64) -> Result<Vec<reg::DeviceCertRecord>, RegistrarError> {
        UserStore::list_device_certs(self.user_store.as_ref(), UserId(user_id))
            .map(|v| v.into_iter().map(to_reg_device_cert).collect())
            .map_err(to_reg_err)
    }

    fn revoke_device_cert(&self, user_id: u64, cert_id: u64) -> Result<(), RegistrarError> {
        UserStore::revoke_device_cert(self.user_store.as_ref(), UserId(user_id), cert_id)
            .map_err(to_reg_err)
    }

    fn list_namespaces(&self, user_id: u64) -> Result<Vec<reg::NamespaceRecord>, RegistrarError> {
        UserStore::list_namespaces(self.user_store.as_ref(), UserId(user_id))
            .map(|v| {
                v.into_iter()
                    .map(|n| reg::NamespaceRecord { name: n.name, prefix: n.prefix, label: n.label })
                    .collect()
            })
            .map_err(to_reg_err)
    }

    fn create_namespace(&self, user_id: u64, name: &str, label: &str) -> Result<(), RegistrarError> {
        UserStore::create_namespace(self.user_store.as_ref(), UserId(user_id), name, label)
            .map_err(to_reg_err)
    }

    fn set_namespace_label(
        &self,
        user_id: u64,
        name: &str,
        label: &str,
    ) -> Result<(), RegistrarError> {
        UserStore::set_namespace_label(self.user_store.as_ref(), UserId(user_id), name, label)
            .map_err(to_reg_err)
    }

    fn delete_namespace(&self, user_id: u64, name: &str) -> Result<(), RegistrarError> {
        UserStore::delete_namespace(self.user_store.as_ref(), UserId(user_id), name)
            .map_err(to_reg_err)
    }

    fn get_holder_labels(
        &self,
        user_id: u64,
    ) -> Result<std::collections::HashMap<String, String>, RegistrarError> {
        UserStore::get_holder_labels(self.user_store.as_ref(), UserId(user_id)).map_err(to_reg_err)
    }

    fn set_holder_label(
        &self,
        user_id: u64,
        holder_id: &str,
        label: &str,
    ) -> Result<(), RegistrarError> {
        UserStore::set_holder_label(self.user_store.as_ref(), UserId(user_id), holder_id, label)
            .map_err(to_reg_err)
    }




    fn forget_holder(&self, user_id: u64, holder: &str) -> Result<u64, RegistrarError> {
        UserStore::forget_holder(self.user_store.as_ref(), UserId(user_id), holder)
            .map_err(to_reg_err)
    }
}

/// The broker's sessions + accounts, seen through the registrar's eyes.
pub struct BrokerRegistrarHost<U, S> {
    pub user_store: Arc<U>,
    pub session_store: Arc<S>,
    /// The domain agent handles are minted under (`<name>@<domain>`).
    pub domain: String,
    /// The hosted-IdP host (tenant status lists live under its `/status/`).
    pub idp_host: String,
    /// Per-account cap on agent identities.
    pub max_agent_identities: usize,
    /// Redeem (consume) a live bridge grant for `(user, email)` — the
    /// app-state `take_bridge_grant` — so an as-you agent for a bridged
    /// (E2) parent mints the way `/device/issue` does (W5-7 / Q6).
    pub bridge_grant: Arc<dyn Fn(UserId, &str) -> Option<chrono::Duration> + Send + Sync>,
}

impl<U: UserStore, S: SessionStore> RegistrarHost for BrokerRegistrarHost<U, S> {
    fn resolve_session(&self, cookies: &Cookies) -> Option<AuthedUser> {
        crate::routes::session::get_session_from_cookies(cookies, self.session_store.as_ref())
            .map(|s| AuthedUser {
                user_id: s.user_id.0,
                password_proven: s.level == crate::store::SessionLevel::Full,
                admitted: s.admitted(),
                login_key_id: s.login_key_id,
                key_signed: false,
                proved_emails: s.proved_emails.clone(),
                csrf_token: s.csrf_token,
            })
    }

    /// The `/device/issue` bar for an agent approval (W5-7 / Q6): the
    /// session must be admitted or have proved the parent (bean 160l);
    /// then `authorize_mint` on the parent's record — for a named agent,
    /// on that record re-typed as an Agent identity, since the agent row
    /// does not exist until after signing — and a bridged parent redeems
    /// its live bridge grant for the bridge's TTL.
    fn authorize_agent_mint(&self, user: &AuthedUser, parent: &str, agent: bool) -> Result<MintVerdict, RegistrarError> {
        use crate::mint::{MintDecision, Voucher};
        use crate::store::SessionLevel;
        if !user.admitted && !user.proved(parent) {
            return Ok(MintVerdict::NotAdmitted);
        }
        let user_id = UserId(user.user_id);
        let rec = self
            .user_store
            .list_emails(user_id)
            .map_err(to_reg_err)?
            .into_iter()
            .find(|e| e.email.eq_ignore_ascii_case(parent) && e.verified)
            .ok_or_else(|| RegistrarError::PolicyRefused("you don't own the delegating identity".into()))?;
        if rec.is_suspended() {
            return Err(RegistrarError::PolicyRefused(
                "this identity is suspended: its parent identity has left the account".into(),
            ));
        }
        let level = if user.password_proven { SessionLevel::Full } else { SessionLevel::Lightweight };
        let for_mint = if agent {
            // The agent rule, applied from the parent's record.
            crate::store::Email { email_type: EmailType::Agent, ..rec.clone() }
        } else {
            rec.clone()
        };
        // The same decision `/device/issue` makes (bean 71vt): a call the
        // device signed with its login key is judged by the account's mint
        // rule; the cookie carries only what the session proved itself.
        let decision = if user.key_signed {
            let met = crate::account_auth::mint_rule_met_for_session(
                self.user_store.as_ref(), user_id, user.login_key_id, &rec.email)
                .map_err(|e| RegistrarError::Internal(e.to_string()))?;
            crate::mint::authorize_mint_on_login_key(&for_mint, met)
        } else {
            crate::mint::authorize_mint(&for_mint, level)
        };
        Ok(match decision {
            MintDecision::Allow => MintVerdict::Allow {
                ttl: chrono::Duration::days(browserid_core::device::DEVICE_CERT_VALIDITY_DAYS),
            },
            MintDecision::NeedPassword => MintVerdict::NeedPassword,
            MintDecision::Reverify => MintVerdict::Reverify,
            MintDecision::Delegate(Voucher::Primary) => MintVerdict::DelegatePrimary,
            MintDecision::Delegate(_) => match (self.bridge_grant)(user_id, &rec.email) {
                Some(ttl) => MintVerdict::Allow { ttl },
                None => MintVerdict::NeedBridgeProof,
            },
        })
    }

    fn record_agent_device_cert(
        &self,
        user_id: u64,
        identity: &str,
        holder: &str,
        pubkey: &str,
        iss: &str,
        issued_at: i64,
        expires_at: i64,
        status_idx: Option<u64>,
        label: Option<&str>,
    ) {
        let ts = |secs: i64| {
            chrono::DateTime::from_timestamp(secs, 0).unwrap_or_else(chrono::Utc::now)
        };
        let rec = crate::store::DeviceCertRecord {
            id: 0,
            user_id: UserId(user_id),
            identities: vec![identity.to_string()],
            purpose: "authentication".to_string(),
            holder: holder.to_string(),
            pubkey: pubkey.to_string(),
            iss: iss.to_string(),
            issued_at: ts(issued_at),
            expires_at: ts(expires_at),
            revoked_at: None,
            // Agent certs recorded here are broker-issued (the registrar's
            // provisioning path) — their bits live on the broker's own list.
            status_uri: status_idx
                .map(|_| browserid_registrar::consent::status_list_uri(&self.domain)),
            status_idx,
            prov: issued_class(self.user_store.as_ref(), UserId(user_id), identity).to_string(),
            login_key_id: None,
        };
        if let Err(e) = self.user_store.insert_device_cert(rec) {
            tracing::warn!("recording agent device cert failed: {e}");
        }
        if let Some(label) = label.map(str::trim).filter(|l| !l.is_empty()) {
            let label: String = label.chars().take(64).collect();
            if let Err(e) = self.user_store.set_holder_label(UserId(user_id), holder, &label) {
                tracing::warn!("labeling agent holder failed: {e}");
            }
        }
    }

    fn set_agent_display_name(&self, user_id: u64, agent_email: &str, name: &str) {
        let name = name.trim();
        if name.is_empty() {
            return;
        }
        let name: String = name.chars().take(64).collect();
        // Only name identities this account actually owns — best-effort.
        match self.user_store.get_email(agent_email) {
            Ok(Some(rec)) if rec.user_id.0 == user_id => {
                if let Err(e) = self.user_store.set_email_display_name(agent_email, Some(&name)) {
                    tracing::warn!("setting agent display name failed: {e}");
                }
            }
            Ok(_) => {}
            Err(e) => tracing::warn!("setting agent display name failed: {e}"),
        }
    }

    fn set_agent_public_name(&self, user_id: u64, agent_email: &str, name: &str) {
        let name = name.trim();
        if name.is_empty() {
            return;
        }
        let name: String = name.chars().take(64).collect();
        // Only name identities this account actually owns — best-effort.
        match self.user_store.get_email(agent_email) {
            Ok(Some(rec)) if rec.user_id.0 == user_id => {
                if let Err(e) = self.user_store.set_email_public_name(agent_email, Some(&name)) {
                    tracing::warn!("setting agent public name failed: {e}");
                }
            }
            Ok(_) => {}
            Err(e) => tracing::warn!("setting agent public name failed: {e}"),
        }
    }

    fn known_agent(
        &self,
        user_id: u64,
        agent_email: &str,
    ) -> Result<Option<KnownAgent>, RegistrarError> {
        // Known = an identity on this account (a minted agent, or the user
        // themself for an as-you agent), or a recorded device cert / external
        // service entry covering the identity. Anything else is a stranger.
        let email_rec = self
            .user_store
            .get_email(agent_email)
            .map_err(to_reg_err)?
            .filter(|e| e.user_id.0 == user_id);
        let cert_created: Option<chrono::DateTime<chrono::Utc>> = self
            .user_store
            .list_device_certs(UserId(user_id))
            .map_err(to_reg_err)?
            .into_iter()
            .filter(|c| c.identities.iter().any(|i| i.eq_ignore_ascii_case(agent_email)))
            .map(|c| c.issued_at)
            .min();
        if email_rec.is_none() && cert_created.is_none() {
            return Ok(None);
        }
        Ok(Some(KnownAgent {
            display_name: email_rec.as_ref().and_then(|e| e.display_name.clone()),
            created_at: cert_created.or(email_rec.and_then(|e| e.verified_at)),
        }))
    }

    fn owns_verified_email(&self, user_id: u64, email: &str) -> Result<bool, RegistrarError> {
        Ok(self
            .user_store
            .list_emails(UserId(user_id))
            .map_err(to_reg_err)?
            .iter()
            .any(|e| e.email.eq_ignore_ascii_case(email) && e.verified))
    }

    fn user_for_verified_email(&self, email: &str) -> Result<Option<u64>, RegistrarError> {
        Ok(self
            .user_store
            .get_email(email)
            .map_err(to_reg_err)?
            .filter(|e| e.verified)
            .map(|e| e.user_id.0))
    }

    fn account_for_presented_identity(&self, email: &str) -> Result<u64, RegistrarError> {
        // Token-lane account resolution (registry-api-v1 §3.1): the caller
        // PROVED the identity with a full presentation. Existing owner wins
        // (same rule as the cookie lane's no-session path); otherwise a fresh
        // account holding exactly this identity — never linking or transfer,
        // which are session ceremonies with no token-lane analogue.
        if let Some(rec) = self.user_store.get_email(email).map_err(to_reg_err)? {
            return Ok(rec.user_id.0);
        }
        let user_id = self.user_store.create_user_no_password().map_err(to_reg_err)?;
        self.user_store
            .add_email_with_type(user_id, email, true, EmailType::Primary)
            .map_err(to_reg_err)?;
        Ok(user_id.0)
    }

    fn revoke_hosted_status(&self, uri: &str, idx: u64) -> Result<bool, RegistrarError> {
        // A hosted tenant's list? (`…/status/<domain>` on our idp host — the
        // broker hosts those lists too, so their bits are ours to flip.)
        let prefix = format!(
            "{}/status/",
            browserid_registrar::consent::public_origin(&self.idp_host)
        );
        let Some(domain) = uri.strip_prefix(&prefix) else {
            return Ok(false);
        };
        match self.user_store.get_tenant(&domain.to_lowercase()).map_err(to_reg_err)? {
            Some(tenant) => {
                self.user_store.tenant_status_revoke_idx(tenant.id, idx).map_err(to_reg_err)?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    fn identity_leaves(&self, user_id: u64, identity: &str, reason: &str) -> Result<(), RegistrarError> {
        use crate::membership::LeaveReason as R;
        let reason = match reason {
            "transferred" => R::Transferred,
            "taken_over" => R::TakenOver,
            "detached" => R::Detached,
            "deleted" => R::Deleted,
            other => return Err(RegistrarError::Internal(format!("unknown leave reason {other}"))),
        };
        crate::membership::identity_leaves(self.user_store.as_ref(), UserId(user_id), identity, reason)
            .map(|_| ())
            .map_err(to_reg_err)
    }

    fn identity_returns(&self, user_id: u64, identity: &str) -> Result<(), RegistrarError> {
        crate::membership::identity_returns(self.user_store.as_ref(), UserId(user_id), identity)
            .map(|_| ())
            .map_err(to_reg_err)
    }

    fn roster(&self, user_id: u64) -> Result<Vec<(String, &'static str)>, RegistrarError> {
        crate::membership::roster(self.user_store.as_ref(), UserId(user_id)).map_err(to_reg_err)
    }

    fn roster_links(&self, user_id: u64) -> Result<Vec<(String, Option<String>, bool)>, RegistrarError> {
        Ok(self
            .user_store
            .list_emails(UserId(user_id))
            .map_err(to_reg_err)?
            .into_iter()
            .filter(|e| e.email_type == EmailType::Agent || e.parent_email.is_some())
            .map(|e| (e.email, e.parent_email, e.email_type == EmailType::Agent))
            .collect())
    }

    fn set_derived_from(&self, user_id: u64, identity: &str, parent: &str) -> Result<(), RegistrarError> {
        // Defence in depth: the registrar checked both are this account's.
        for email in [identity, parent] {
            let rec = self.user_store.get_email(email).map_err(to_reg_err)?;
            if rec.map(|r| r.user_id) != Some(UserId(user_id)) {
                return Err(RegistrarError::PolicyRefused("not this account's identity".into()));
            }
        }
        self.user_store.set_parent_email(identity, Some(parent)).map_err(to_reg_err)
    }

    fn account_has_password(&self, user_id: u64) -> Result<bool, RegistrarError> {
        self.user_store.has_password(UserId(user_id)).map_err(to_reg_err)
    }

    fn sweep_holds(&self) -> Result<(), RegistrarError> {
        crate::membership::sweep_holds(self.user_store.as_ref(), chrono::Utc::now())
            .map(|_| ())
            .map_err(to_reg_err)
    }

    fn account_public_id(&self, user_id: u64) -> Result<String, RegistrarError> {
        self.user_store.account_public_id(UserId(user_id)).map_err(to_reg_err)
    }

    fn account_for_public_id(&self, public_id: &str) -> Result<Option<u64>, RegistrarError> {
        Ok(self
            .user_store
            .user_for_public_id(public_id)
            .map_err(to_reg_err)?
            .map(|u| u.0))
    }

    fn identity_holder(&self, identity: &str) -> Result<Option<u64>, RegistrarError> {
        Ok(self
            .user_store
            .get_email(identity)
            .map_err(to_reg_err)?
            .filter(|e| e.email_type != EmailType::Agent && !e.is_suspended())
            .map(|e| e.user_id.0))
    }

    fn identity_suspended_on(&self, user_id: u64, identity: &str) -> Result<bool, RegistrarError> {
        Ok(self
            .user_store
            .get_suspended_identity(UserId(user_id), identity)
            .map_err(to_reg_err)?
            .is_some())
    }

    fn create_empty_account(&self) -> Result<u64, RegistrarError> {
        Ok(self.user_store.create_user_no_password().map_err(to_reg_err)?.0)
    }

    fn create_account_with_identity(&self, identity: &str, iss: &str) -> Result<u64, RegistrarError> {
        let user_id = self.user_store.create_user_no_password().map_err(to_reg_err)?;
        self.add_identity(user_id.0, identity, iss)?;
        Ok(user_id.0)
    }

    fn add_identity(&self, user_id: u64, identity: &str, iss: &str) -> Result<(), RegistrarError> {
        // The broker's own issuance keeps the row a Secondary (broker-vouched)
        // identity; anything else is a primary-issued one.
        let kind = if iss.eq_ignore_ascii_case(&self.domain) { EmailType::Secondary } else { EmailType::Primary };
        self.user_store
            .add_email_with_type(UserId(user_id), identity, true, kind)
            .map_err(to_reg_err)
    }

    fn transfer_identity(&self, from: u64, to: u64, identity: &str, reason: &str) -> Result<(), RegistrarError> {
        use crate::membership::LeaveReason as R;
        let reason = match reason {
            "transferred" => R::Transferred,
            "taken_over" => R::TakenOver,
            other => return Err(RegistrarError::Internal(format!("unknown transfer reason {other}"))),
        };
        // A change of holder at the issuer too, when we are it (hg2j).
        self.user_store
            .revoke_user_certs_for_email(UserId(from), identity)
            .map_err(to_reg_err)?;
        crate::membership::transfer_out(self.user_store.as_ref(), UserId(from), UserId(to), identity, reason)
            .map(|_| ())
            .map_err(to_reg_err)
    }

    fn restore_identity(&self, user_id: u64, identity: &str, iss: &str) -> Result<(), RegistrarError> {
        self.add_identity(user_id, identity, iss)?;
        crate::membership::identity_returns(self.user_store.as_ref(), UserId(user_id), identity)
            .map(|_| ())
            .map_err(to_reg_err)
    }

    fn detach_identity(&self, user_id: u64, identity: &str) -> Result<(), RegistrarError> {
        crate::membership::detach(self.user_store.as_ref(), UserId(user_id), identity)
            .map(|_| ())
            .map_err(to_reg_err)
    }

    fn delete_account(&self, user_id: u64) -> Result<(), RegistrarError> {
        let store = self.user_store.as_ref();
        let emails = store.list_emails(UserId(user_id)).map_err(to_reg_err)?;
        for e in emails.into_iter().filter(|e| e.email_type != EmailType::Agent && !e.is_suspended()) {
            crate::membership::identity_leaves(store, UserId(user_id), &e.email, crate::membership::LeaveReason::Deleted)
                .map_err(to_reg_err)?;
            store.remove_email(UserId(user_id), &e.email).map_err(to_reg_err)?;
        }
        Ok(())
    }

    fn agent_identities(&self, user_id: u64) -> Result<Vec<AgentIdentity>, RegistrarError> {
        Ok(self
            .user_store
            .list_emails(UserId(user_id))
            .map_err(to_reg_err)?
            .into_iter()
            .filter(|e| e.email_type == EmailType::Agent)
            .map(|e| AgentIdentity {
                email: e.email,
                parent_email: e.parent_email,
            })
            .collect())
    }

    fn reserve_agent_names(
        &self,
        user_id: u64,
        delegator: &str,
        names: &[String],
    ) -> Result<(), RegistrarError> {
        // Pre-scan: any handle owned by another account (or a non-agent) is taken.
        let mut taken = Vec::new();
        for name in names {
            let email = browserid_registrar::agent_identity_email(delegator, name);
            if let Some(rec) = self.user_store.get_email(&email).map_err(to_reg_err)? {
                if rec.user_id.0 != user_id || rec.email_type != EmailType::Agent {
                    taken.push(name.clone());
                }
            }
        }
        if !taken.is_empty() {
            return Err(RegistrarError::NamesTaken(taken));
        }
        // Quota: count existing active agent identities + the new ones to create.
        let existing = self.user_store.list_emails(UserId(user_id)).map_err(to_reg_err)?;
        let active = existing
            .iter()
            .filter(|e| e.email_type == EmailType::Agent && e.verified)
            .count();
        let new_count = names
            .iter()
            .filter(|name| {
                let email = browserid_registrar::agent_identity_email(delegator, name);
                !existing.iter().any(|e| e.email.eq_ignore_ascii_case(&email))
            })
            .count();
        if active + new_count > self.max_agent_identities {
            return Err(RegistrarError::PolicyRefused(
                "agent identity quota exceeded for this account".into(),
            ));
        }
        // Create the handles that don't exist yet, parented to the delegator.
        for name in names {
            let email = browserid_registrar::agent_identity_email(delegator, name);
            if self.user_store.get_email(&email).map_err(to_reg_err)?.is_none() {
                self.user_store
                    .add_email_with_type(UserId(user_id), &email, true, EmailType::Agent)
                    .map_err(to_reg_err)?;
                self.user_store
                    .set_parent_email(&email, Some(delegator))
                    .map_err(to_reg_err)?;
            }
        }
        Ok(())
    }
}

/// Foreign-IdP key discovery for external warrant requests (§6.6), backed by
/// the broker's DNSSEC-rooted [`FallbackFetcher`]. A foreign domain without
/// DNSSEC resolves to the fallback broker's key — the same rooting rule as
/// everywhere else — so a cert its claimed issuer didn't sign can never pass.
pub struct BrokerIssuerResolver {
    pub fetcher: Arc<crate::fallback_fetcher::FallbackFetcher>,
}

impl browserid_registrar::IssuerKeyResolver for BrokerIssuerResolver {
    fn resolve_issuer_key<'a>(
        &'a self,
        domain: &'a str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<browserid_core::IssuerKeys, RegistrarError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let result = self.fetcher.discover(domain).await.map_err(|e| {
                RegistrarError::ValidationError(format!(
                    "issuer discovery failed for '{domain}': {e}"
                ))
            })?;
            result.document.issuer_keys.ok_or_else(|| {
                RegistrarError::ValidationError(format!(
                    "no identity key published for '{domain}'"
                ))
            })
        })
    }

    fn resolve_issuer<'a>(
        &'a self,
        domain: &'a str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<browserid_registrar::ResolvedIssuer, RegistrarError>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let result = self.fetcher.discover(domain).await.map_err(|e| {
                RegistrarError::ValidationError(format!(
                    "issuer discovery failed for '{domain}': {e}"
                ))
            })?;
            let keys = result.document.issuer_keys.clone().ok_or_else(|| {
                RegistrarError::ValidationError(format!(
                    "no identity key published for '{domain}'"
                ))
            })?;
            Ok(browserid_registrar::ResolvedIssuer {
                keys,
                // The `host=` of the domain's validated `_browserid` record
                // (hosted primaries, g5qt) — same trust root as the key.
                serving_host: result.serving_host.clone(),
            })
        })
    }
}

/// The broker's core §6 verification stack behind the registry API token
/// lane (registry-api-v1 §3): `verify_access_with_dns` with the broker's
/// own public origin as audience, the accepted fallback and a fail-closed
/// status context, plus the per-call status re-check token-authed
/// endpoints run on the bound config cert.
pub struct BrokerPresentationVerifier<U: UserStore, S: SessionStore, E: crate::email::EmailSender>
{
    pub state: Arc<crate::state::AppState<U, S, E>>,
}

impl<U, S, E> browserid_registrar::api::PresentationVerifier for BrokerPresentationVerifier<U, S, E>
where
    U: UserStore + 'static,
    S: SessionStore + 'static,
    E: crate::email::EmailSender + 'static,
{

    fn check_status_ref<'a>(
        &'a self,
        uri: &'a str,
        idx: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, String>> + Send + 'a>>
    {
        Box::pin(async move {
            let state = &self.state;
            // Authority routing: our own list is
            // authoritative locally; a hosted tenant's list lives under the
            // idp host's /status/<domain>; anything else is a foreign list,
            // fetched and verified fail-closed.
            let own_uri = browserid_registrar::consent::status_list_uri(&state.domain);
            if uri == own_uri {
                return state.user_store.is_status_revoked_idx(idx).map_err(|e| e.to_string());
            }
            let idp_status_prefix = format!(
                "{}/status/",
                browserid_registrar::consent::public_origin(&state.idp_host)
            );
            if let Some(tenant) = uri
                .strip_prefix(&idp_status_prefix)
                .and_then(|d| state.user_store.get_tenant(&d.to_lowercase()).ok().flatten())
            {
                return state
                    .user_store
                    .tenant_status_is_revoked(tenant.id, idx)
                    .map_err(|e| e.to_string());
            }
            let fetcher = state
                .fallback_fetcher()
                .await
                .map_err(|e| format!("DNS discovery not configured: {e}"))?;
            let r = browserid_core::StatusRef { uri: uri.to_string(), idx };
            crate::verifier::check_foreign_status_fresh(
                &r,
                fetcher.as_ref(),
                &state.foreign_status_lists,
                !crate::routes::session::cookie_secure(&state.domain),
            )
            .await
            .map_err(|e| e.to_string())
        })
    }

    /// A hosted tenant's list (`…/status/<domain>` on the idp host): the
    /// broker serves it and signs it with the tenant's key, so a managed-agent
    /// registration whose bit is on it is signed with that key too.
    fn hosted_status_list(
        &self,
        uri: &str,
    ) -> Option<Box<dyn browserid_registrar::api::HostedStatusList>> {
        let prefix = format!(
            "{}/status/",
            browserid_registrar::consent::public_origin(&self.state.idp_host)
        );
        let domain = uri.strip_prefix(&prefix)?.to_lowercase();
        let tenant = self.state.user_store.get_tenant(&domain).ok().flatten()?;
        // The list must be the one `GET /status/<domain>` serves: an active
        // tenant, addressed by its own domain.
        if tenant.status != crate::store::TenantStatus::Active || tenant.domain != domain {
            return None;
        }
        Some(Box::new(TenantStatusList { state: self.state.clone(), tenant }))
    }

    /// The §7.1 validity bar behind `attach` (§5.2.4): issuer-conformant
    /// key from DNSSEC discovery, signature, fail-closed status at the
    /// cert's own authority, with distinguishable refusals for §7.1's `invalid_cert`
    /// vocabulary.
    fn verify_device_cert<'a>(
        &'a self,
        cert: &'a str,
        expected_purpose: &'a str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<
                        browserid_registrar::api::VerifiedDeviceCert,
                        browserid_registrar::api::DeviceCertRefusal,
                    >,
                > + Send
                + 'a,
        >,
    > {
        use browserid_core::device::{DeviceCert, Purpose};
        use browserid_registrar::api::DeviceCertRefusal as Refusal;
        Box::pin(async move {
            let state = &self.state;
            let cert = DeviceCert::parse(cert).map_err(|e| Refusal::Malformed(e.to_string()))?;
            let cc = cert.claims();
            let purpose = match cc.purpose {
                Purpose::Authentication => "authentication",
                Purpose::Authorization => "authorization",
            };
            if purpose != expected_purpose {
                return Err(Refusal::WrongPurpose(format!(
                    "purpose is '{purpose}', expected '{expected_purpose}'"
                )));
            }
            if cert.is_expired() {
                return Err(Refusal::Expired);
            }
            let Some(identity) = cc.identities.iter().find(|i| !i.contains('*')) else {
                return Err(Refusal::Malformed("cert carries no concrete identity".into()));
            };
            let Some(domain) = browserid_core::identity::email_domain(identity) else {
                return Err(Refusal::Malformed(format!("malformed identity '{identity}'")));
            };
            let fetcher = state
                .fallback_fetcher()
                .await
                .map_err(|e| Refusal::Internal(format!("DNS discovery not configured: {e}")))?;
            // The operator's accepted-fallback set (registry-api-v1 §5.3):
            // the broker's registry accepts its own fallback role only.
            let accepted = vec![state.domain.clone()];
            let key = crate::verifier::resolve_conformant_key(
                fetcher.as_ref(),
                &accepted,
                domain,
                &cc.iss,
            )
            .await
            .map_err(Refusal::IssuerNotAccepted)?;
            if cert.verify_issuer(&key).is_err() {
                return Err(Refusal::SignatureInvalid);
            }
            if let Some(r) = &cc.status {
                match self.check_status_ref(&r.uri, r.idx).await {
                    Ok(false) => {}
                    Ok(true) => return Err(Refusal::Revoked("the cert's status bit is set".into())),
                    Err(e) => {
                        return Err(Refusal::Revoked(format!(
                            "status unverifiable (fail-closed): {e}"
                        )))
                    }
                }
            }
            Ok(browserid_registrar::api::VerifiedDeviceCert {
                identities: cc.identities.clone(),
                purpose: purpose.to_string(),
                holder: cc.holder.as_str().to_string(),
                pubkey: cc.public_key.to_typed(),
                iss: cc.iss.clone(),
                iat: cc.iat,
                exp: cc.exp,
                status_uri: cc.status.as_ref().map(|s| s.uri.clone()),
                status_idx: cc.status.as_ref().map(|s| s.idx),
            })
        })
    }
}

/// One hosted tenant's status list, for managed-agent registrations.
struct TenantStatusList<U: UserStore, S: SessionStore, E: crate::email::EmailSender> {
    state: Arc<crate::state::AppState<U, S, E>>,
    tenant: crate::store::Tenant,
}

impl<U, S, E> browserid_registrar::api::HostedStatusList for TenantStatusList<U, S, E>
where
    U: UserStore + 'static,
    S: SessionStore + 'static,
    E: crate::email::EmailSender + 'static,
{
    fn domain(&self) -> String {
        self.tenant.domain.clone()
    }

    fn slot(&self, subject: &str) -> Result<(u64, browserid_core::KeyPair), String> {
        // The key first: no index is taken on a list this deployment
        // cannot sign.
        let keystore = self
            .state
            .tenant_keystore
            .as_ref()
            .ok_or_else(|| "tenant keystore not configured".to_string())?;
        let key = keystore
            .unseal(&self.tenant.domain, &self.tenant.private_key_sealed)
            .map_err(|e| format!("tenant key unseal: {e}"))?;
        // Cert subjects on this list are typed public keys; a registration's
        // is prefixed so the two can never meet.
        let idx = self
            .state
            .user_store
            .tenant_status_allocate(self.tenant.id, &format!("agent|{subject}"))
            .map_err(|e| e.to_string())?;
        Ok((idx, key))
    }
}

#[cfg(test)]
mod reserve_tests {
    use super::*;
    use crate::store::memory::{InMemorySessionStore, InMemoryUserStore};

    fn host(max: usize) -> (BrokerRegistrarHost<InMemoryUserStore, InMemorySessionStore>, u64, u64) {
        let us = Arc::new(InMemoryUserStore::new());
        let u1 = us.create_user("x").unwrap().0;
        let u2 = us.create_user("y").unwrap().0;
        let h = BrokerRegistrarHost {
            user_store: us,
            session_store: Arc::new(InMemorySessionStore::new()),
            domain: "browserid.me".into(),
            idp_host: "idp.browserid.me".into(),
            max_agent_identities: max,
            bridge_grant: Arc::new(|_, _| None),
        };
        (h, u1, u2)
    }

    #[test]
    fn reserve_creates_locks_and_is_idempotent() {
        let (h, u1, u2) = host(10);
        h.reserve_agent_names(u1, "alice@browserid.me", &["bot".into()]).unwrap();
        // idempotent for the owner
        h.reserve_agent_names(u1, "alice@browserid.me", &["bot".into()]).unwrap();
        // the identity now exists, parented to the delegator
        let rec = h.user_store.get_email("bot@browserid.me").unwrap().unwrap();
        assert_eq!(rec.email_type, EmailType::Agent);
        assert_eq!(rec.parent_email.as_deref(), Some("alice@browserid.me"));
        // another account cannot take it
        match h.reserve_agent_names(u2, "bob@browserid.me", &["bot".into()]) {
            Err(RegistrarError::NamesTaken(v)) => assert_eq!(v, vec!["bot".to_string()]),
            other => panic!("expected NamesTaken, got {other:?}"),
        }
    }

    #[test]
    fn reserve_enforces_quota() {
        let (h, u1, _) = host(1);
        h.reserve_agent_names(u1, "alice@browserid.me", &["a".into()]).unwrap();
        match h.reserve_agent_names(u1, "alice@browserid.me", &["b".into()]) {
            Err(RegistrarError::PolicyRefused(_)) => {}
            other => panic!("expected PolicyRefused, got {other:?}"),
        }
    }

    // The name is the full local-part (no translation): `<name>@<owner-domain>`.
    // For fallback owners the names are sub-addresses (`alice+shared`), so two
    // different owners' handles cannot collide.
    #[test]
    fn reserve_uses_name_at_owner_domain_scoped_per_owner() {
        let (h, u1, u2) = host(10);
        h.reserve_agent_names(u1, "alice@gmail.com", &["alice+shared".into()]).unwrap();
        let rec = h.user_store.get_email("alice+shared@gmail.com").unwrap().unwrap();
        assert_eq!(rec.email_type, EmailType::Agent);
        assert_eq!(rec.parent_email.as_deref(), Some("alice@gmail.com"));
        // A different owner's sub-address does not collide.
        h.reserve_agent_names(u2, "bob@gmail.com", &["bob+shared".into()]).unwrap();
        assert!(h.user_store.get_email("bob+shared@gmail.com").unwrap().is_some());
        // Idempotent for the owner.
        h.reserve_agent_names(u1, "alice@gmail.com", &["alice+shared".into()]).unwrap();
    }
}
