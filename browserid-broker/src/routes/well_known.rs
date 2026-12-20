//! /.well-known/browserid endpoint

use std::sync::Arc;

use axum::extract::State;
use axum::Json;

use browserid_core::discovery::SupportDocument;

use crate::email::EmailSender;
use crate::state::AppState;
use crate::store::{SessionStore, UserStore};

/// GET /.well-known/browserid
///
/// Host-aware: when the request arrives on the hosted-primary IdP host (what
/// tenants name in their record's `host=`, bean g5qt), serve the tenant §7
/// support document, pointing at the `/idp/*` surface, with the keys of the
/// tenant named by `?domain=`. Otherwise serve the broker's own doc.
pub async fn get_support_document<U, S, E>(
    State(state): State<Arc<AppState<U, S, E>>>,
    headers: axum::http::HeaderMap,
    axum::extract::Query(query): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Json<SupportDocument>
where
    U: UserStore,
    S: SessionStore,
    E: EmailSender,
{
    let host = headers
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    // The idp host differs from the broker's own domain only when a dedicated
    // origin is configured; when they coincide the broker doc wins (a hosted
    // primary then shares the origin, which is fine locally/in tests).
    if !state.idp_host.eq_ignore_ascii_case(&state.domain)
        && host.eq_ignore_ascii_case(&state.idp_host)
    {
        let mut doc = super::hosted_idp::tenant_support_document(state.wallet_origins(&state.idp_host));
        // One host serves every tenant, so the keys served are those of the
        // tenant the caller names (`?domain=<tenant>`). They are untrusted
        // until matched against that tenant's own `_browserid` record.
        if let Some(domain) = query.get("domain") {
            if let Ok(Some(tenant)) = state.user_store.get_tenant(&domain.to_ascii_lowercase()) {
                if let Ok(key) = browserid_core::PublicKey::parse(&tenant.public_key) {
                    doc.keys = vec![key];
                }
                // A domain whose admin opted in is also served at the
                // deployment's staging broker (bean c64o).
                if tenant.allow_staging {
                    let list = doc.wallet_origins.get_or_insert_with(Vec::new);
                    for o in &state.staging_wallet_origins {
                        if !list.iter().any(|x| x.eq_ignore_ascii_case(o)) {
                            list.push(o.clone());
                        }
                    }
                }
            }
        }
        return Json(doc);
    }

    let mut doc = SupportDocument::new()
        .with_authentication("/auth")
        .with_provisioning("/provision")
        // The fallback presents as a primary (fallback-idp-api-v1 §2): the
        // ceremony page + the headless mint, the same two keys any primary
        // advertises. The legacy `device-cert` batch API retired with the
        // /auth/device_cert lane (bean 2jfh) — issuance is ceremony-page-
        // internal, through the /device/issue core.
        .with_device_authorization("/device-authorize")
        .with_access_cert("/access/mint")
        // Accepted http(s) wallet return origins (fallback-idp-api-v1 §3.1),
        // so a web wallet can fail before the user signs in.
        .with_wallet_origins(state.wallet_origins(&state.domain));
    // Admission-record flows (spec §7.5): the support advertisement resources
    // capability-detect before using the credential-less connection lane.
    // Advertised only when the consent surface is on.
    if state.agent_provisioning_enabled {
        doc = doc.with_record_grants("/warrant/record-request");
        // Registry discovery (registry-api-v1 §5.5): the token lane's entry
        // point. All URLs are absolute and same-origin by construction —
        // clients MUST reject off-origin values, so never derive these from
        // request headers. `browser` keys are defined by the fallback-IdP
        // spec (§5): `account` opens the registry's account-management page.
        let origin = browserid_registrar::consent::public_origin(&state.domain);
        doc = doc.with_registry(browserid_core::discovery::RegistrySupport {
            version: 1,
            endpoint: format!("{origin}/api/v1"),
            status_list: browserid_registrar::consent::status_list_uri(&state.domain),
            browser: [
                ("account".to_string(), format!("{origin}/account")),
                ("login".to_string(), format!("{origin}/registry-login")),
            ]
            .into_iter()
            .collect(),
            login_methods: vec!["login_page".to_string(), "stored_key".to_string()],
        });
    }

    // The document serves the issuer's typed keys (spec §3.1). They are
    // untrusted on their own: a verifier keeps a key only when its hash is
    // in the authenticated `_browserid` record (§3.2 step 5, bean zexp).
    //
    // DEV exception (localhost only): the fallback fetcher's
    // dev_local_broker path has no record to consult and, by design, trusts
    // the keys a localhost broker serves here.
    doc.keys = state.issuer_keys.keys().to_vec();
    doc.key_statement = state.key_statement.clone();
    doc.contact = state.contact.clone();

    Json(doc)
}
