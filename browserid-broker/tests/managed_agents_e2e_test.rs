//! Managed agents, joined end to end (docs/plans/2026-12-12-managed-agents-build-plan.md):
//! the pieces built side by side and so far tested against fakes, run
//! against each other.
//!
//! - the REAL broker and registrar, in-process on a loopback port;
//! - the manager is `browserid_agent::manager::Manager`, calling the real
//!   `/api/v1/agents/register` and `/retire` with its own `Proof` header;
//! - the agent is `browserid_agent::DeviceAgent`, minting its access cert at
//!   the real `/access/mint` and presenting seven objects;
//! - the audience is `browserid_verifier::verify_chain_core`, a relying
//!   party of its own: the broker's status list is a FOREIGN list to it,
//!   fetched over HTTP from the broker on every verification;
//! - the owner cuts off through the real `/api/v1/agents/revoke` and
//!   `/api/v1/warrants/revoke`, under a registry session.
//!
//! The manager grant is signed by the owner's config key and recorded
//! through the registry's own `warrants/allocate_status` + `warrants/register`
//! (what a wallet does once the owner approves). The request that leads to
//! that approval (the foreign-grantee request and its consent page) is not
//! driven here: it needs a fetch from the audience's origin.
//!
//! No DNS: the offline switch makes every `_browserid` lookup inside the
//! broker an authenticated denial, so every address is the broker's to
//! issue for (it is the fallback); the audience's discovery is a pinned key.

mod common;

use std::sync::Arc;

use browserid_agent::manager::{Manager, RecordRequest};
use browserid_agent::{AgentError, DeviceAgent, DeviceCredential};
use browserid_broker::{routes, AppState, InMemorySessionStore, InMemoryUserStore};
use browserid_core::chain::{AgentRegistration, VerifiedChain};
use browserid_core::device::{DeviceCert, HolderMatcher, Warrant};
use browserid_core::discovery::SupportDocument;
use browserid_core::{IssuerKeys, KeyPair, PublicKey, ScopeEntry, StatusListToken, StatusRef};
use browserid_verifier::{
    verify_access_with_dns, verify_chain_core, Discoverer, FallbackResult, StatusCtx, VerifierError,
};
use chrono::Duration;
use common::MockEmailSender;
use serde_json::{json, Value};

const OWNER: &str = "dana@example.com";
const MANAGER: &str = "fleet-manager@example.com";
const AUD: &str = "https://shop.example";
const PASSWORD: &str = "password123";

// ---------------------------------------------------------------------------
// The broker, live on a loopback port.
// ---------------------------------------------------------------------------

struct Live {
    /// `http://127.0.0.1:{port}`.
    base: String,
    /// `127.0.0.1:{port}`: the broker's domain, and the `iss` of what it issues.
    domain: String,
    client: reqwest::Client,
    email_sender: MockEmailSender,
    idp: PublicKey,
}

/// Every `_browserid` lookup answers as an authenticated denial, off the
/// network (`browserid_dnssec::OFFLINE_DNS_ENV`, read once per process). Set
/// before anything in this process can have read it.
fn offline_dns() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| std::env::set_var(browserid_dnssec::OFFLINE_DNS_ENV, "1"));
}

async fn live_broker() -> Live {
    offline_dns();
    assert!(browserid_dnssec::offline_for_tests(), "this test must not reach a resolver");
    let keypair = KeyPair::generate();
    let idp = keypair.public_key();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let domain = format!("127.0.0.1:{port}");
    let email_sender = Arc::new(MockEmailSender::new());
    let mut state: AppState<InMemoryUserStore, InMemorySessionStore, MockEmailSender> =
        AppState::new_with_arcs(
            keypair,
            domain.clone(),
            Arc::new(InMemoryUserStore::new()),
            Arc::new(InMemorySessionStore::new()),
            email_sender.clone(),
        );
    state.agent_provisioning_enabled = true;
    let app = routes::create_router(Arc::new(state));
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Live {
        base: format!("http://{domain}"),
        domain,
        client: reqwest::Client::builder().no_proxy().build().unwrap(),
        email_sender: MockEmailSender { sent: email_sender.sent.clone(), notices: email_sender.notices.clone() },
        idp,
    }
}

impl Live {
    fn status_uri(&self) -> String {
        format!("{}/.well-known/browserid-status", self.base)
    }

    /// The broker's status list as it serves it now, verified under its key.
    async fn status_list(&self) -> StatusListToken {
        let uri = self.status_uri();
        let text = self.client.get(&uri).send().await.unwrap().text().await.unwrap();
        let list = StatusListToken::parse(text.trim()).unwrap();
        list.verify_issuer(&IssuerKeys::single(self.idp.clone()).unwrap(), &uri).unwrap();
        list
    }
}

fn set_cookie(resp: &reqwest::Response, name: &str) -> String {
    resp.headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|s| s.strip_prefix(&format!("{name}=")).map(|r| r.split(';').next().unwrap()))
        .unwrap_or_else(|| panic!("no {name} cookie set"))
        .to_string()
}

/// One device's two certs, as the broker issued them, and their keys.
struct Device {
    device_cert: String,
    device_kp: KeyPair,
    config_cert: String,
    config_kp: KeyPair,
    holder: String,
}

/// Sign `email` up at the broker (the mailed code, a password) and issue one
/// device its authentication and config certs.
async fn signup(l: &Live, email: &str) -> Device {
    let post = |path: &str, body: Value| l.client.post(format!("{}{path}", l.base)).json(&body);
    let r = post("/wsapi/stage_signin_code", json!({"email": email, "pass": PASSWORD})).send().await.unwrap();
    assert_eq!(r.status(), 200, "stage {email}: {:?}", r.text().await);
    let code = l.email_sender.get_code(email).expect("signup code mailed");
    let r = post("/wsapi/complete_signin_code", json!({"email": email, "token": code})).send().await.unwrap();
    assert_eq!(r.status(), 200, "complete {email}");
    let r = post("/wsapi/authenticate_user", json!({"email": email, "pass": PASSWORD})).send().await.unwrap();
    assert_eq!(r.status(), 200, "authenticate {email}");
    let session = set_cookie(&r, "browserid_session");

    let ctx: Value = l
        .client
        .get(format!("{}/wsapi/session_context", l.base))
        .header("cookie", format!("browserid_session={session}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let (device_kp, config_kp) = (KeyPair::generate(), KeyPair::generate());
    let r = l
        .client
        .post(format!("{}/device/issue", l.base))
        .header("cookie", format!("browserid_session={session}"))
        .json(&json!({
            "csrf": ctx["csrf_token"].as_str().expect("csrf token"),
            "email": email,
            "device_pubkey": device_kp.public_key().to_typed(),
            "config_pubkey": config_kp.public_key().to_typed(),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "device/issue {email}");
    let certs: Value = r.json().await.unwrap();
    let device_cert = certs["device_cert"].as_str().unwrap().to_string();
    let holder = DeviceCert::parse(&device_cert).unwrap().holder().as_str().to_string();
    Device { device_cert, device_kp, config_cert: certs["config_cert"].as_str().unwrap().to_string(), config_kp, holder }
}

// ---------------------------------------------------------------------------
// The owner's registry session (registry-api-v1 §4): what a wallet holds.
// ---------------------------------------------------------------------------

fn proof(method: &str, htu: &str, body: Option<&[u8]>, kp: &KeyPair, now: i64, jti: &str) -> String {
    browserid_registrar::session::build_proof(method, htu, body, kp, now, jti)
}

fn jti() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    format!("{}", SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos())
}

async fn post_proven(l: &Live, path: &str, bytes: Vec<u8>, header: String, bearer: Option<&str>) -> (u16, Value) {
    let mut req = l.client.post(format!("{}{path}", l.base)).header("proof", header).header("content-type", "application/json");
    if let Some(t) = bearer {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let r = req.body(bytes).send().await.unwrap();
    let status = r.status().as_u16();
    (status, r.json().await.unwrap_or(json!(null)))
}

struct Session {
    token: String,
    login_kp: KeyPair,
}

/// The new-device flow: lookup, the login page (password), login with a
/// fresh login key, attach the config cert.
async fn login_session(l: &Live, email: &str, d: &Device) -> Session {
    let cert_entry = |htu: &str, now: i64, jti: &str| {
        json!({ "cert": d.config_cert, "proof": proof("POST", htu, None, &d.config_kp, now, jti) })
    };
    let now = chrono::Utc::now().timestamp();

    let path = "/api/v1/accounts/lookup";
    let htu = format!("{}{path}", l.base);
    let j = jti();
    let bytes = json!({ "identity": email, "certs": [cert_entry(&htu, now, &j)] }).to_string().into_bytes();
    let header = proof("POST", &htu, Some(&bytes), &d.config_kp, now, &j);
    let (status, body) = post_proven(l, path, bytes, header, None).await;
    assert_eq!(status, 200, "lookup: {body}");
    let account = body["account"].as_str().unwrap().to_string();

    let r = l
        .client
        .post(format!("{}/wsapi/registry_login", l.base))
        .json(&json!({ "account": account, "password": PASSWORD, "return_origin": l.base }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "login page");
    let page: Value = r.json().await.unwrap();

    let login_kp = KeyPair::generate();
    let path = "/api/v1/login";
    let htu = format!("{}{path}", l.base);
    let j = jti();
    let key = json!({
        "pubkey": login_kp.public_key().to_typed(),
        "label": "test wallet",
        "proof": proof("POST", &htu, None, &login_kp, now, &j),
    });
    let bytes = json!({ "account": account, "method": "login_page", "token": page["login"], "login_key": key })
        .to_string()
        .into_bytes();
    let header = proof("POST", &htu, Some(&bytes), &login_kp, now, &j);
    let (status, body) = post_proven(l, path, bytes, header, None).await;
    assert_eq!(status, 200, "login: {body}");
    let token = body["token"].as_str().unwrap().to_string();

    let path = "/api/v1/account/attach";
    let htu = format!("{}{path}", l.base);
    let j = jti();
    let bytes = json!({ "identity": email, "certs": [cert_entry(&htu, now, &j)] }).to_string().into_bytes();
    let header = proof("POST", &htu, Some(&bytes), &login_kp, now, &j);
    let (status, body) = post_proven(l, path, bytes, header, Some(&token)).await;
    assert_eq!(status, 200, "attach: {body}");
    Session { token, login_kp }
}

/// A call under the owner's session: `Authorization: Bearer` + `Proof`.
async fn session_call(l: &Live, s: &Session, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
    let htu = format!("{}{path}", l.base);
    let bytes = body.as_ref().map(|b| b.to_string().into_bytes());
    let header = browserid_registrar::session::build_proof_now(method, &htu, bytes.as_deref(), &s.login_kp);
    let req = if method == "GET" { l.client.get(&htu) } else { l.client.post(&htu) };
    let req = req.header("authorization", format!("Bearer {}", s.token)).header("proof", header);
    let req = match bytes {
        Some(b) => req.header("content-type", "application/json").body(b),
        None => req,
    };
    let r = req.send().await.unwrap();
    let status = r.status().as_u16();
    (status, r.json().await.unwrap_or(json!(null)))
}

// ---------------------------------------------------------------------------
// The audience: a verifier of its own, with pinned discovery.
// ---------------------------------------------------------------------------

/// Discovery as the audience would have it after DNSSEC: `example.com`
/// publishes no issuer, so it resolves to the fallback broker, whose key is
/// pinned here. Any other lookup is a test bug.
struct Pinned {
    broker: String,
    key: PublicKey,
}

impl Discoverer for Pinned {
    fn discover(
        &self,
        domain: &str,
    ) -> impl std::future::Future<Output = Result<FallbackResult, VerifierError>> + Send {
        let r = if domain == self.broker || domain == "example.com" {
            Ok(FallbackResult {
                document: SupportDocument::new().with_discovered_key(self.key.clone()),
                authoritative_domain: self.broker.clone(),
                is_primary: false,
                serving_host: None,
                expires: None,
            })
        } else {
            Err(VerifierError::Discovery(format!("unexpected discovery of '{domain}'")))
        };
        async move { r }
    }
}

/// The audience's status context. Its own list is elsewhere, so every ref in
/// the presentation is on a foreign list: the broker's, fetched from the
/// broker. The cache starts empty each time: a verifier that has held the
/// list for less than its freshness window would not see a new bit yet.
macro_rules! audience_ctx {
    ($cache:expr) => {
        StatusCtx {
            own_uri: "https://shop.example/.well-known/browserid-status".into(),
            is_own_revoked: &|_| Err("no ref in this test is on the audience's own list".into()),
            cache: $cache,
            allow_private_hosts: true,
        }
    };
}

async fn verify(l: &Live, presentation: &str) -> Result<VerifiedChain, String> {
    let disc = Pinned { broker: l.domain.clone(), key: l.idp.clone() };
    let cache = browserid_verifier::StatusLists::new();
    verify_chain_core(presentation, AUD, &disc, &[l.domain.clone()], audience_ctx!(&cache)).await
}

// ---------------------------------------------------------------------------
// The cast.
// ---------------------------------------------------------------------------

struct World {
    l: Live,
    owner: Session,
    manager: Manager,
    /// The manager grant: its JWS, the registry's id for it, its status ref.
    grant: String,
    grant_id: u64,
    grant_status: StatusRef,
}

/// An owner with a registry session, and a manager holding the owner's
/// grant for [`AUD`]: `post`, `read`, and the marker that lets it pass them on.
async fn world() -> World {
    let l = live_broker().await;
    let owner_device = signup(&l, OWNER).await;
    let owner = login_session(&l, OWNER, &owner_device).await;
    let mgr = signup(&l, MANAGER).await;

    // The owner's wallet: allocate the ref, sign with the config key, record.
    let scopes = ["post", "read", "manage:agents"];
    let (status, alloc) = session_call(&l, &owner, "POST", "/api/v1/warrants/allocate_status",
        Some(json!({"grantee": MANAGER, "audience": AUD, "scopes": scopes}))).await;
    assert_eq!(status, 200, "{alloc}");
    let grant_status = StatusRef { uri: alloc["uri"].as_str().unwrap().into(), idx: alloc["idx"].as_u64().unwrap() };
    assert_eq!(grant_status.uri, l.status_uri());
    let grant = Warrant::create(
        OWNER,
        MANAGER,
        HolderMatcher::new(mgr.holder.as_str()).unwrap(),
        AUD,
        scopes.iter().map(|s| s.to_string()).collect(),
        Duration::days(30),
        &owner_device.config_kp,
        Some(grant_status.clone()),
    )
    .unwrap()
    .encoded()
    .to_string();
    let (status, body) = session_call(&l, &owner, "POST", "/api/v1/warrants/register",
        Some(json!({"warrant": grant, "config_cert": owner_device.config_cert}))).await;
    assert_eq!(status, 200, "{body}");
    let grant_id = body["id"].as_u64().unwrap();

    // The manager: its own two certs and keys, and the grant as it arrives
    // (`warrant~owner_config_cert`).
    let mut manager = Manager::new(mgr.device_kp.clone(), &mgr.device_cert, mgr.config_kp.clone(), &mgr.config_cert).unwrap().allow_private_hosts();
    assert_eq!(manager.identity(), MANAGER);
    assert_eq!(manager.add_grant(&grant, &owner_device.config_cert).unwrap(), (OWNER.to_string(), AUD.to_string()));

    World { l, owner, manager, grant, grant_id, grant_status }
}

/// An agent: an address with a device cert from the broker, held headless.
struct Agent {
    email: String,
    holder: String,
    agent: DeviceAgent,
}

async fn agent(l: &Live, email: &str) -> Agent {
    let d = signup(l, email).await;
    let agent = DeviceAgent::new(DeviceCredential {
        device_key: browserid_agent::stored_key(&d.device_kp),
        agent_device_cert: d.device_cert.clone(),
        idp: l.base.clone(),
        access_mint: None,
        identity: None,
    })
    .unwrap();
    assert_eq!(agent.email(), email);
    Agent { email: email.to_string(), holder: d.holder, agent }
}

impl World {
    /// The manager connects `a`: registers it at the owner's registry (found
    /// from the grant's `status.uri`), signs its record for [`AUD`] passing on
    /// `post` only, and hands over the five objects.
    async fn connect(&self, a: &mut Agent) -> AgentRegistration {
        let registration = self.manager.register(&self.grant_status.uri, AUD, &a.email).await.unwrap();
        let record = self
            .manager
            .sign_record(RecordRequest {
                audience: AUD,
                agent_identity: &a.email,
                holder: HolderMatcher::new(a.holder.as_str()).unwrap(),
                scopes: vec!["post".into()],
                registration: &registration,
                validity: None,
            })
            .unwrap();
        let bundle = self.manager.bundle_for(AUD, &record, &registration).unwrap();
        assert_eq!(a.agent.add_managed_grant(&bundle).unwrap(), AUD);
        registration
    }

    /// The registry's id for the registration of `agent`, from the owner's
    /// list: the manager's row carries its agents.
    async fn agent_row(&self, agent: &str) -> Value {
        let (status, body) = session_call(&self.l, &self.owner, "GET", "/api/v1/warrants", None).await;
        assert_eq!(status, 200, "{body}");
        let row = body["warrants"].as_array().unwrap().iter().find(|w| w["id"] == self.grant_id).expect("the grant is listed").clone();
        row["agents"].as_array().expect("a manager's row carries agents").iter().find(|a| a["agent"] == agent)
            .unwrap_or_else(|| panic!("{agent} is not listed under the manager: {row}")).clone()
    }
}

/// The verified chain says who is who.
fn assert_chain(chain: &VerifiedChain, agent: &str) {
    assert_eq!(chain.owner(), OWNER);
    assert_eq!(chain.actor(), agent);
    assert_eq!(chain.manager(), Some(MANAGER));
    let scopes: Vec<&str> = chain.scope_entries().iter().map(ScopeEntry::scope).collect();
    assert_eq!(scopes, ["post"], "the agent record's scopes, not the manager grant's");
}

// ---------------------------------------------------------------------------
// The flows.
// ---------------------------------------------------------------------------

/// Granted, registered, signed, presented, verified; then the owner revokes
/// the one agent and both the presentation in hand and a new one are
/// refused on the registration's bit.
#[tokio::test]
async fn an_agent_acts_for_its_owner_until_the_owner_cuts_it_off() {
    let w = world().await;
    let l = &w.l;
    let mut a = agent(l, "buyer-1@example.com").await;

    // Register over HTTP, with the manager's own Proof header.
    let registration = w.connect(&mut a).await;
    let rc = registration.claims();
    assert_eq!((rc.grantor.as_str(), rc.manager.as_str(), rc.grantee.as_str()), (OWNER, MANAGER, a.email.as_str()));
    assert_eq!(rc.status.uri, w.grant_status.uri, "the registration's bit is on the grant's list");
    assert_ne!(rc.status.idx, w.grant_status.idx, "and is its own");
    registration.verify_issuer(&IssuerKeys::single(l.idp.clone()).unwrap(), &l.status_uri()).unwrap();
    // Registering again answers with the same registration.
    let again = w.manager.register(&l.base, AUD, &a.email).await.unwrap();
    assert_eq!(again.encoded(), registration.encoded());

    // The agent presents seven objects; the audience verifies them.
    let presentation = a.agent.assertion_for(AUD).await.unwrap();
    let parts: Vec<&str> = presentation.split('~').collect();
    assert_eq!(parts.len(), 7);
    assert_eq!(parts[4], registration.encoded());
    assert_eq!(parts[5], w.grant);
    let chain = verify(l, &presentation).await.expect("the chain verifies");
    assert_chain(&chain, &a.email);
    assert_eq!(chain.links.len(), 1);
    assert_eq!(chain.links[0].registration_status, rc.status);
    assert_eq!(chain.access.warrant_status.as_ref(), Some(&w.grant_status));

    // The hosted entry point reports the same.
    let disc = Pinned { broker: l.domain.clone(), key: l.idp.clone() };
    let cache = browserid_verifier::StatusLists::new();
    let r = verify_access_with_dns(&presentation, AUD, &disc, &[l.domain.clone()], audience_ctx!(&cache)).await;
    assert_eq!(r.status, "okay", "{:?}", r.reason);
    assert_eq!(r.email.as_deref(), Some(OWNER));
    assert_eq!(r.grantee.as_deref(), Some(a.email.as_str()));
    assert_eq!(r.actor.as_deref(), Some(a.email.as_str()));
    assert_eq!(r.manager.as_deref(), Some(MANAGER));
    let refs = r.status_refs.expect("status refs for later re-checks");
    assert!(refs.contains(&rc.status) && refs.contains(&w.grant_status), "{refs:?}");
    // Another audience is not this one.
    assert!(verify_chain_core(&presentation, "https://elsewhere.example", &disc, &[l.domain.clone()], audience_ctx!(&cache)).await.is_err());

    // The owner sees the agent under the manager, and cuts it off.
    let row = w.agent_row(&a.email).await;
    assert_eq!(row["revoked"], false);
    assert_eq!(row["status"], json!({ "uri": rc.status.uri, "idx": rc.status.idx }));
    let (status, body) = session_call(l, &w.owner, "POST", "/api/v1/agents/revoke", Some(json!({ "id": row["id"] }))).await;
    assert_eq!(status, 204, "{body}");
    let list = l.status_list().await;
    assert!(list.is_revoked(rc.status.idx));
    assert!(!list.is_revoked(w.grant_status.idx), "the manager grant is untouched");

    // The same presentation, and one composed now, are refused on that bit.
    // (Composed within the same second the two can be byte-equal: the
    // assertion carries no nonce and the signature is deterministic.)
    let fresh = a.agent.assertion_for(AUD).await.unwrap();
    for p in [&presentation, &fresh] {
        assert_eq!(verify(l, p).await.unwrap_err(), "registration revoked");
    }
    let r = verify_access_with_dns(&fresh, AUD, &disc, &[l.domain.clone()], audience_ctx!(&browserid_verifier::StatusLists::new())).await;
    assert_eq!((r.status.as_str(), r.reason.as_deref()), ("failure", Some("registration revoked")));
    assert_eq!(w.agent_row(&a.email).await["revoked"], true);
}

/// Revoking the manager grant cuts off every agent under it, on the
/// warrant's bit: the agent's own registration is untouched.
#[tokio::test]
async fn revoking_the_manager_grant_cuts_off_its_agents() {
    let w = world().await;
    let l = &w.l;
    let mut a = agent(l, "buyer-2@example.com").await;
    let registration = w.connect(&mut a).await;
    let presentation = a.agent.assertion_for(AUD).await.unwrap();
    assert_chain(&verify(l, &presentation).await.expect("the chain verifies"), &a.email);

    let (status, body) = session_call(l, &w.owner, "POST", "/api/v1/warrants/revoke", Some(json!({ "id": w.grant_id }))).await;
    assert_eq!(status, 204, "{body}");
    let list = l.status_list().await;
    assert!(list.is_revoked(w.grant_status.idx));
    assert!(!list.is_revoked(registration.claims().status.idx), "the agent's own bit is untouched");

    let fresh = a.agent.assertion_for(AUD).await.unwrap();
    for p in [&presentation, &fresh] {
        assert_eq!(verify(l, p).await.unwrap_err(), "warrant revoked");
    }
    // The grant registers nothing more.
    let e = w.manager.register(&l.base, AUD, "buyer-late@example.com").await.unwrap_err();
    assert!(matches!(&e, AgentError::Registry { status: 422, reason } if reason.contains("grant_not_live")), "{e:?}");
}

/// The manager retires an agent it registered: what it held is refused from
/// then on. Registered again, the agent gets a new registration on a new
/// index, and the retired one stays refused. The manager names
/// the agent with its domain in another case throughout: the registry keys
/// on the normalized form, and the agent holds what the registry signed.
#[tokio::test]
async fn a_retired_agent_is_refused_and_registered_again_starts_afresh() {
    let w = world().await;
    let l = &w.l;
    let mut a = agent(l, "buyer-3@example.com").await;
    let as_typed = "buyer-3@EXAMPLE.com";

    let registration = w.manager.register(&l.base, AUD, as_typed).await.unwrap();
    assert_eq!(registration.claims().grantee, a.email, "registered under the normalized address");
    assert_eq!(w.connect(&mut a).await.encoded(), registration.encoded());
    let presentation = a.agent.assertion_for(AUD).await.unwrap();
    assert_chain(&verify(l, &presentation).await.expect("the chain verifies"), &a.email);

    // Retire: final, and a second retire is as good as the first.
    for _ in 0..2 {
        w.manager.retire(&l.base, OWNER, as_typed).await.unwrap();
    }
    let list = l.status_list().await;
    assert!(list.is_revoked(registration.claims().status.idx));
    assert!(!list.is_revoked(w.grant_status.idx));
    let fresh = a.agent.assertion_for(AUD).await.unwrap();
    for p in [&presentation, &fresh] {
        assert_eq!(verify(l, p).await.unwrap_err(), "registration revoked");
    }
    assert_eq!(w.agent_row(&a.email).await["revoked"], true);

    // Registering it again, however the address is typed: one new
    // registration, on an index of its own. The retired one stays revoked.
    assert!(matches!(
        w.manager.register(&l.base, AUD, as_typed).await,
        Err(browserid_agent::AgentError::Registry { status: 409, reason }) if reason.contains("agent_revoked")
    ));
    let again = w.manager.register_again_under(&l.base, OWNER, AUD, as_typed).await.unwrap();
    assert_eq!(w.manager.register(&l.base, AUD, &a.email).await.unwrap().encoded(), again.encoded());
    assert_eq!(again.claims().grantee, a.email);
    assert_ne!(again.claims().status.idx, registration.claims().status.idx);
    let list = l.status_list().await;
    assert!(list.is_revoked(registration.claims().status.idx) && !list.is_revoked(again.claims().status.idx));
    assert_eq!(w.agent_row(&a.email).await["revoked"], false);
    // What the agent held before still fails; connected again, it acts.
    assert_eq!(verify(l, &presentation).await.unwrap_err(), "registration revoked");
    assert_eq!(w.connect(&mut a).await.encoded(), again.encoded());
    let p = a.agent.assertion_for(AUD).await.unwrap();
    assert_chain(&verify(l, &p).await.expect("the new registration verifies"), &a.email);
    // And it can be retired and registered once more.
    w.manager.retire(&l.base, OWNER, &a.email).await.unwrap();
    assert_eq!(verify(l, &p).await.unwrap_err(), "registration revoked");
    let third = w.manager.register_again_under(&l.base, OWNER, AUD, &a.email).await.unwrap();
    assert!(![registration.claims().status.idx, again.claims().status.idx].contains(&third.claims().status.idx));
    // Another agent under the same grant is unaffected.
    let mut b = agent(l, "buyer-4@example.com").await;
    w.connect(&mut b).await;
    let p = b.agent.assertion_for(AUD).await.unwrap();
    assert_chain(&verify(l, &p).await.expect("another agent still acts"), &b.email);
}
