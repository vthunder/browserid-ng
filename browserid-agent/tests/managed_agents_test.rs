//! Managed agents, the holder side (docs/plans/2026-12-12-managed-agents-build-plan.md,
//! stage 5): a manager registers an agent and signs its record, the agent
//! holds the five objects and presents seven, and browserid-core verifies
//! the chain.
//!
//! Two directions:
//! - everything built with this crate's helpers, against a fake registry and
//!   IdP that check what is sent;
//! - a chain built by the JS SDK (`sdk/agent/managed.test.mjs`, which pins
//!   `sdk/agent/test-vectors/managed-chain-v1.json` to what it signs),
//!   verified here with `ChainPresentation::verify_at`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use browserid_agent::manager::{Manager, RecordRequest};
use browserid_agent::{AgentError, DeviceAgent, DeviceCredential};
use browserid_core::chain::{
    object_hash, AgentRecord, AgentRegistration, ChainPresentation, StatusSubject, MANAGE_AGENTS,
};
use browserid_core::device::{
    AccessCert, AccessPresentation, AccessRequest, Binding, DeviceCert, HolderMatcher, Warrant,
};
use browserid_core::{Cap, Holder, KeyPair, PublicKey, Purpose, ScopeEntry, ScopeParams, StatusRef};
use chrono::Duration;
use serde_json::{json, Value};

const OWNER: &str = "dan@owner.example";
const OWNER_IDP: &str = "owner.example";
const MANAGER: &str = "manager@manager.example";
const MANAGER_IDP: &str = "manager.example";
const AGENT: &str = "dan+buyer@agents.example";
const AUD: &str = "https://rp.example";

fn capped(scope: &str, amount: &str) -> ScopeEntry {
    ScopeEntry::Parameterized(ScopeParams {
        scope: scope.into(),
        mode: None,
        cap: Some(Cap { amount: amount.into(), currency: "USD".into(), window: None }),
        counterparties: None,
        max_duration: None,
        min_reputation: None,
    })
}
fn holder_binding(m: &str) -> Binding {
    Binding::Holder { matcher: HolderMatcher::new(m).unwrap() }
}

/// One server playing the agent's IdP (`/access/mint`) and the owner's
/// registry (`/api/v1/agents/*`).
struct Srv {
    /// `127.0.0.1:<port>`: the IdP's `iss`.
    domain: String,
    idp: KeyPair,
    registry: KeyPair,
    status_uri: String,
    /// (path, body) of every registry call that passed the lane checks.
    calls: Mutex<Vec<(String, Value)>>,
    registrations: Mutex<HashMap<String, String>>,
}

async fn mint(State(s): State<Arc<Srv>>, Json(body): Json<Value>) -> Json<Value> {
    let req = AccessRequest::parse(body["access_request"].as_str().unwrap()).unwrap();
    let c = req.claims();
    let cert = AccessCert::create(
        &s.domain,
        &c.identity,
        c.holder.clone(),
        &c.access_key,
        Duration::hours(24),
        &s.idp,
        None,
    )
    .unwrap();
    Json(json!({ "access_cert": cert.encoded() }))
}

/// The manager's lane, as registry-api-v1 §5.7 states it: no session, the
/// auth cert in the body, a `Proof` header by that cert's key over the exact
/// body bytes, for this endpoint.
fn check_lane(s: &Srv, headers: &HeaderMap, path: &str, body: &str) -> (Value, DeviceCert) {
    let v: Value = serde_json::from_str(body).unwrap();
    let cert = DeviceCert::parse(v["device_cert"].as_str().unwrap()).unwrap();
    assert_eq!(cert.purpose(), Purpose::Authentication, "the body carries the AUTH cert");
    assert!(headers.get("authorization").is_none(), "no session on the manager's lane");
    let proof = headers.get("proof").expect("Proof header").to_str().unwrap();
    let parts: Vec<&str> = proof.split('.').collect();
    assert_eq!(parts.len(), 3);
    let header: Value = serde_json::from_slice(&B64.decode(parts[0]).unwrap()).unwrap();
    let claims: Value = serde_json::from_slice(&B64.decode(parts[1]).unwrap()).unwrap();
    assert_eq!(header["typ"], "browserid-registry-proof-v1");
    assert_eq!(header["alg"], cert.public_key().algorithm().jws_alg());
    assert_eq!(header["kid"], cert.public_key().kid(), "kid names the auth cert's key");
    cert.public_key()
        .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &B64.decode(parts[2]).unwrap())
        .expect("the proof is signed by the auth cert's key");
    assert_eq!(claims["htm"], "POST");
    assert_eq!(claims["htu"], format!("http://{}{path}", s.domain));
    assert_eq!(
        claims["bh"].as_str().unwrap(),
        object_hash(body).trim_start_matches("sha256:"),
        "bh binds the exact body bytes"
    );
    assert!((claims["iat"].as_i64().unwrap() - chrono::Utc::now().timestamp()).abs() <= 300);
    assert!(!claims["jti"].as_str().unwrap().is_empty());
    s.calls.lock().unwrap().push((path.to_string(), v.clone()));
    (v, cert)
}

async fn register(
    State(s): State<Arc<Srv>>,
    headers: HeaderMap,
    body: String,
) -> (StatusCode, Json<Value>) {
    let (v, cert) = check_lane(&s, &headers, "/api/v1/agents/register", &body);
    let mut fields: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    fields.sort_unstable();
    // `renew` is sent only when it is asked for.
    assert!(fields == ["agent", "device_cert", "warrant"] || (fields == ["agent", "device_cert", "renew", "warrant"] && v["renew"] == true), "{fields:?}");
    let grant = Warrant::parse(v["warrant"].as_str().unwrap()).unwrap();
    let g = grant.claims();
    assert!(cert.authorizes_identity(&g.grantee), "the cert names the grant's grantee");
    let agent = v["agent"].as_str().unwrap();
    if agent.starts_with("refused@") {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "forbidden", "reason": "registration_refused" })),
        );
    }
    let mut regs = s.registrations.lock().unwrap();
    let next = 77 + regs.len() as u64;
    let registration = regs
        .entry(format!("{}|{}|{agent}", g.grantor, g.grantee))
        .or_insert_with(|| {
            AgentRegistration::create(
                "127.0.0.1",
                &g.grantor,
                &g.grantee,
                agent,
                StatusRef { uri: s.status_uri.clone(), idx: next },
                &s.registry,
            )
            .unwrap()
            .encoded()
            .to_string()
        })
        .clone();
    (StatusCode::OK, Json(json!({ "registration": registration })))
}

async fn retire(State(s): State<Arc<Srv>>, headers: HeaderMap, body: String) -> StatusCode {
    let (v, _) = check_lane(&s, &headers, "/api/v1/agents/retire", &body);
    let mut fields: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    fields.sort_unstable();
    assert_eq!(fields, ["agent", "device_cert", "grantor", "manager"]);
    StatusCode::NO_CONTENT
}

async fn start() -> (String, Arc<Srv>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let domain = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    let base = format!("http://{domain}");
    let srv = Arc::new(Srv {
        status_uri: format!("{base}/.well-known/browserid-status"),
        domain,
        idp: KeyPair::generate(),
        registry: KeyPair::generate(),
        calls: Mutex::new(Vec::new()),
        registrations: Mutex::new(HashMap::new()),
    });
    let app = Router::new()
        .route("/access/mint", post(mint))
        .route("/api/v1/agents/register", post(register))
        .route("/api/v1/agents/retire", post(retire))
        .with_state(srv.clone());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (base, srv)
}

fn cert(idp: &KeyPair, iss: &str, purpose: Purpose, holder: &str, identity: &str, key: &KeyPair) -> DeviceCert {
    DeviceCert::create(
        iss,
        &key.public_key(),
        purpose,
        Holder::new(holder).unwrap(),
        vec![identity.to_string()],
        Duration::days(90),
        idp,
        None,
    )
    .unwrap()
}

/// The owner, the manager with one grant held, and the agent.
struct World {
    base: String,
    srv: Arc<Srv>,
    owner_idp: KeyPair,
    manager_idp: KeyPair,
    owner_config: KeyPair,
    owner_cert: DeviceCert,
    grant: Warrant,
    manager: Manager,
    agent: DeviceAgent,
}

async fn world() -> World {
    let (base, srv) = start().await;
    let (owner_idp, manager_idp) = (KeyPair::generate(), KeyPair::generate());
    let (owner_config, manager_config, manager_auth, agent_device) =
        (KeyPair::generate(), KeyPair::generate(), KeyPair::generate(), KeyPair::generate());

    let owner_cert = cert(&owner_idp, OWNER_IDP, Purpose::Authorization, "br.main", OWNER, &owner_config);
    let manager_config_cert =
        cert(&manager_idp, MANAGER_IDP, Purpose::Authorization, "mg.main", MANAGER, &manager_config);
    let manager_auth_cert =
        cert(&manager_idp, MANAGER_IDP, Purpose::Authentication, "mg.main", MANAGER, &manager_auth);
    let agent_cert = cert(&srv.idp, &srv.domain, Purpose::Authentication, "ag.one", AGENT, &agent_device);

    let grant = Warrant::create_v2(
        OWNER,
        MANAGER,
        holder_binding("mg.*"),
        AUD,
        vec![MANAGE_AGENTS.into(), "sign:sbo:post".into(), capped("contract:deal", "100.00")],
        Duration::days(30),
        &owner_config,
        StatusRef { uri: srv.status_uri.clone(), idx: 42 },
    )
    .unwrap();

    let mut manager = Manager::new(
        manager_auth,
        manager_auth_cert.encoded(),
        manager_config,
        manager_config_cert.encoded(),
    )
    .unwrap();
    assert_eq!(manager.identity(), MANAGER);
    assert_eq!(
        manager.add_grant(grant.encoded(), owner_cert.encoded()).unwrap(),
        (OWNER.to_string(), AUD.to_string())
    );
    // The owner writes where the registry is: by itself the manager asks
    // public hosts only, and this one is not.
    assert!(matches!(manager.register(&base, AUD, AGENT).await, Err(AgentError::RegistryUnreachable(_))));
    assert!(srv.calls.lock().unwrap().is_empty());
    let manager = manager.allow_private_hosts();

    let agent = DeviceAgent::new(DeviceCredential {
        device_key: browserid_agent::stored_key(&agent_device),
        agent_device_cert: agent_cert.encoded().to_string(),
        idp: base.clone(),
        access_mint: None,
        identity: None,
    })
    .unwrap();

    World { base, srv, owner_idp, manager_idp, owner_config, owner_cert, grant, manager, agent }
}

impl World {
    fn record(&self, registration: &AgentRegistration, scopes: Vec<ScopeEntry>) -> Result<AgentRecord, AgentError> {
        self.manager.sign_record(RecordRequest {
            audience: AUD,
            agent_identity: &registration.claims().grantee,
            holder: HolderMatcher::new("ag.one").unwrap(),
            scopes,
            registration,
            validity: None,
        })
    }
    fn idp_key(&self, iss: &str) -> browserid_core::Result<PublicKey> {
        Ok(match iss {
            OWNER_IDP => self.owner_idp.public_key(),
            MANAGER_IDP => self.manager_idp.public_key(),
            d if d == self.srv.domain => self.srv.idp.public_key(),
            other => panic!("unexpected issuer {other}"),
        })
    }
}

#[tokio::test]
async fn a_manager_connects_an_agent_and_core_verifies_its_seven_objects() {
    let mut w = world().await;

    // Register: the device-signed lane (checked by the fake registry).
    let registration = w.manager.register(&w.base, AUD, AGENT).await.unwrap();
    let rc = registration.claims();
    assert_eq!((rc.grantor.as_str(), rc.manager.as_str(), rc.grantee.as_str()), (OWNER, MANAGER, AGENT));
    {
        let calls = w.srv.calls.lock().unwrap();
        assert_eq!(calls[0].0, "/api/v1/agents/register");
        assert_eq!(calls[0].1["warrant"], w.grant.encoded());
        assert_eq!(calls[0].1["agent"], AGENT);
    }
    // Registering again returns the same registration.
    let again = w.manager.register(&format!("{}/", w.base), AUD, AGENT).await.unwrap();
    assert_eq!(again.encoded(), registration.encoded());

    // Sign the record: narrowed (a stricter cap), under the grant.
    let scopes = vec![ScopeEntry::from("sign:sbo:post"), capped("contract:deal", "50.00")];
    let record = w.record(&registration, scopes.clone()).unwrap();
    assert_eq!(record.claims().parent, object_hash(w.grant.encoded()));
    assert_eq!(record.claims().status, registration.claims().status);
    assert_eq!(record.claims().exp - record.claims().iat, 24 * 3600);

    // The agent holds the five objects and presents seven.
    let bundle = w.manager.bundle_for(AUD, &record, &registration).unwrap();
    assert_eq!(bundle.split('~').count(), 5);
    assert_eq!(w.agent.add_managed_grant(&bundle).unwrap(), AUD);
    assert!(w.agent.is_managed_grant(AUD));
    assert_eq!(w.agent.grant_expiry(AUD), Some(record.claims().exp));
    assert_eq!(w.agent.grant_expiry("https://elsewhere.example"), None);

    let presentation = w.agent.assertion_for(AUD).await.unwrap();
    let parts: Vec<&str> = presentation.split('~').collect();
    assert_eq!(parts.len(), 7);
    assert_eq!(parts[2..].join("~"), bundle, "the five held objects follow the actor, unchanged");

    let chain = ChainPresentation::parse(&presentation).unwrap();
    assert_eq!(chain.links.len(), 1);
    let verified = chain
        .verify(
            AUD,
            |iss| w.idp_key(iss),
            |host, uri| {
                assert_eq!(host, "127.0.0.1");
                assert_eq!(uri, w.srv.status_uri);
                Ok(w.srv.registry.public_key())
            },
        )
        .expect("core verifies the chain the helpers built");
    assert_eq!(verified.owner(), OWNER);
    assert_eq!(verified.actor(), AGENT);
    assert_eq!(verified.manager(), Some(MANAGER));
    assert_eq!(verified.scope_entries(), scopes.as_slice());
    let checks = verified.status_checks();
    assert_eq!(checks.len(), 5);
    assert_eq!(
        checks.iter().find(|c| c.subject == StatusSubject::Registration).unwrap().status,
        Some(registration.claims().status.clone())
    );

    // Retire: the same lane, naming the registration by its three identities.
    w.manager.retire(&w.base, OWNER, AGENT).await.unwrap();
    let calls = w.srv.calls.lock().unwrap();
    let (path, body) = calls.last().unwrap();
    assert_eq!(path, "/api/v1/agents/retire");
    assert_eq!((body["grantor"].as_str(), body["manager"].as_str(), body["agent"].as_str()), (Some(OWNER), Some(MANAGER), Some(AGENT)));
}

#[tokio::test]
async fn sign_record_narrows_and_the_registry_may_refuse() {
    let w = world().await;
    let registration = w.manager.register(&w.base, AUD, AGENT).await.unwrap();
    let refused = |scopes: Vec<ScopeEntry>| w.record(&registration, scopes).unwrap_err().to_string();

    assert!(refused(vec!["sign:sbo:delete".into()]).contains("not in the manager grant"));
    assert!(refused(vec![MANAGE_AGENTS.into()]).contains("must not carry manage:agents"));
    assert!(refused(vec!["contract:deal".into()]).contains("looser"), "the cap must be carried");
    assert!(refused(vec![capped("contract:deal", "500.00")]).contains("looser"));
    assert!(refused(vec![]).contains("at least one scope"));
    // Equal and stricter both pass (the JS SDK accepts equal only).
    w.record(&registration, vec![capped("contract:deal", "100.00")]).unwrap();
    w.record(&registration, vec![capped("contract:deal", "0.01")]).unwrap();

    // The registration must be the agent's, and a grant must be held.
    let other = w.manager.register(&w.base, AUD, "other@agents.example").await.unwrap();
    let wrong = w.manager.sign_record(RecordRequest {
        audience: AUD,
        agent_identity: AGENT,
        holder: HolderMatcher::new("ag.one").unwrap(),
        scopes: vec!["sign:sbo:post".into()],
        registration: &other,
        validity: None,
    });
    assert!(wrong.unwrap_err().to_string().contains("is for 'other@agents.example'"));
    assert!(matches!(
        w.manager.register(&w.base, "https://elsewhere.example", AGENT).await,
        Err(AgentError::NoWarrant { .. })
    ));
    match w.manager.register(&w.base, AUD, "refused@agents.example").await {
        Err(AgentError::Registry { status: 403, reason }) => {
            assert_eq!(reason, "forbidden: registration_refused")
        }
        other => panic!("expected a registry refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn a_manager_holds_only_grants_it_can_pass_on() {
    let mut w = world().await;
    let grant = |grantee: &str, holder: &str, scopes: Vec<ScopeEntry>, key: &KeyPair| {
        Warrant::create_v2(
            OWNER,
            grantee,
            holder_binding(holder),
            AUD,
            scopes,
            Duration::days(30),
            key,
            StatusRef { uri: w.srv.status_uri.clone(), idx: 43 },
        )
        .unwrap()
    };
    let passable = || vec![ScopeEntry::from(MANAGE_AGENTS), "sign:sbo:post".into()];
    let owner_cert = w.owner_cert.encoded().to_string();
    let mut refused = |g: Warrant| w.manager.add_grant(g.encoded(), &owner_cert).unwrap_err().to_string();

    assert!(refused(grant(MANAGER, "mg.*", vec!["sign:sbo:post".into()], &w.owner_config)).contains("does not carry manage:agents"));
    assert!(refused(grant("other@manager.example", "mg.*", passable(), &w.owner_config)).contains("this manager is"));
    assert!(refused(grant(MANAGER, "zz.*", passable(), &w.owner_config)).contains("holder does not cover"));
    assert!(refused(grant(MANAGER, "mg.*", passable(), &KeyPair::generate())).contains("not signed by the owner config cert"));

    // A second owner at the same audience: the grantor must then be named.
    let eve_config = KeyPair::generate();
    let eve_cert = cert(&w.owner_idp, OWNER_IDP, Purpose::Authorization, "br.eve", "eve@owner.example", &eve_config);
    let eve_grant = Warrant::create_v2(
        "eve@owner.example",
        MANAGER,
        holder_binding("mg.main"),
        AUD,
        passable(),
        Duration::days(30),
        &eve_config,
        StatusRef { uri: w.srv.status_uri.clone(), idx: 44 },
    )
    .unwrap();
    w.manager.add_grant(eve_grant.encoded(), eve_cert.encoded()).unwrap();
    assert_eq!(w.manager.grants().len(), 2);
    assert!(w.manager.register(&w.base, AUD, AGENT).await.unwrap_err().to_string().contains("name the grantor"));
    let reg = w.manager.register_under(&w.base, "eve@owner.example", AUD, AGENT).await.unwrap();
    // sign_record and bundle_for find the owner from the registration and the record.
    let record = w.record(&reg, vec!["sign:sbo:post".into()]).unwrap();
    assert_eq!(record.claims().grantor, "eve@owner.example");
    let bundle = w.manager.bundle_for(AUD, &record, &reg).unwrap();
    assert_eq!(bundle.split('~').nth(4), Some(eve_cert.encoded()));
}

fn refused(agent: &mut DeviceAgent, bundle: String) -> String {
    match agent.add_managed_grant(&bundle) {
        Err(AgentError::InvalidManagedGrant(m)) => m,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn add_managed_grant_refuses_another_identity_and_a_misordered_bundle() {
    let mut w = world().await;
    let registration = w.manager.register(&w.base, AUD, AGENT).await.unwrap();
    let record = w.record(&registration, vec!["sign:sbo:post".into()]).unwrap();
    let bundle = w.manager.bundle_for(AUD, &record, &registration).unwrap();
    let p: Vec<&str> = bundle.split('~').collect();

    // A record for another identity.
    let other_reg = w.manager.register(&w.base, AUD, "other@agents.example").await.unwrap();
    let other_record = w.record(&other_reg, vec!["sign:sbo:post".into()]).unwrap();
    let m = refused(&mut w.agent, w.manager.bundle_for(AUD, &other_record, &other_reg).unwrap());
    assert!(m.contains("grantee is 'other@agents.example', this identity is 'dan+buyer@agents.example'"), "{m}");

    // A record bound to another holder.
    let elsewhere = w
        .manager
        .sign_record(RecordRequest {
            audience: AUD,
            agent_identity: AGENT,
            holder: HolderMatcher::new("ag.two").unwrap(),
            scopes: vec!["sign:sbo:post".into()],
            registration: &registration,
            validity: None,
        })
        .unwrap();
    assert!(refused(&mut w.agent, [elsewhere.encoded(), p[1], p[2], p[3], p[4]].join("~")).contains("holder does not cover"));

    // Mis-ordered: every object present, in another order.
    assert!(refused(&mut w.agent, [p[0], p[2], p[1], p[3], p[4]].join("~")).contains("at position 2"));
    assert!(refused(&mut w.agent, [p[3], p[4], p[0], p[1], p[2]].join("~")).contains("at position 1"));
    assert!(refused(&mut w.agent, [p[0], p[1], p[2], p[4], p[3]].join("~")).contains("at position 4"));
    // The wrong number of objects.
    assert!(refused(&mut w.agent, [p[3], p[4]].join("~")).contains("expected five objects"));
    assert!(refused(&mut w.agent, format!("x~y~{bundle}")).contains("expected five objects"));

    // Right types, wrong joins.
    let other_grant = Warrant::create_v2(
        OWNER,
        MANAGER,
        holder_binding("mg.*"),
        AUD,
        vec![MANAGE_AGENTS.into(), "sign:sbo:post".into()],
        Duration::days(30),
        &w.owner_config,
        StatusRef { uri: w.srv.status_uri.clone(), idx: 99 },
    )
    .unwrap();
    assert!(refused(&mut w.agent, [p[0], p[1], p[2], other_grant.encoded(), p[4]].join("~")).contains("parent is not the presented manager grant"));
    assert!(refused(&mut w.agent, [p[0], p[1], other_reg.encoded(), p[3], p[4]].join("~")).contains("registration is not for this owner"));
    assert!(refused(&mut w.agent, [p[0], p[4], p[2], p[3], p[4]].join("~")).contains("not signed by the manager's config cert key"));
    assert!(refused(&mut w.agent, [p[0], p[1], p[2], p[3], p[1]].join("~")).contains("not signed by the owner's config cert key"));

    // An expired record is refused on the way in.
    let stale = w
        .manager
        .sign_record(RecordRequest {
            audience: AUD,
            agent_identity: AGENT,
            holder: HolderMatcher::new("ag.one").unwrap(),
            scopes: vec!["sign:sbo:post".into()],
            registration: &registration,
            validity: Some(Duration::seconds(-30)),
        })
        .unwrap();
    assert!(refused(&mut w.agent, w.manager.bundle_for(AUD, &stale, &registration).unwrap()).contains("has expired"));

    assert!(w.agent.warranted_audiences().is_empty(), "nothing was held");
    assert!(matches!(w.agent.assertion_for(AUD).await, Err(AgentError::NoWarrant { .. })));
}

#[tokio::test]
async fn a_fresh_record_replaces_the_held_one_and_the_latest_grant_wins() {
    let mut w = world().await;
    let registration = w.manager.register(&w.base, AUD, AGENT).await.unwrap();
    let sign = |validity: Duration| {
        w.manager
            .sign_record(RecordRequest {
                audience: AUD,
                agent_identity: AGENT,
                holder: HolderMatcher::new("ag.one").unwrap(),
                scopes: vec!["sign:sbo:post".into()],
                registration: &registration,
                validity: Some(validity),
            })
            .unwrap()
    };

    // A short record, then the reissued one: same registration, later expiry.
    let short = sign(Duration::hours(1));
    w.agent.add_managed_grant(&w.manager.bundle_for(AUD, &short, &registration).unwrap()).unwrap();
    assert_eq!(w.agent.grant_expiry(AUD), Some(short.claims().exp));
    let fresh = sign(Duration::hours(24));
    let fresh_bundle = w.manager.bundle_for(AUD, &fresh, &registration).unwrap();
    w.agent.add_managed_grant(&fresh_bundle).unwrap();
    assert_eq!(w.agent.grant_expiry(AUD), Some(fresh.claims().exp));
    assert!(fresh.claims().exp > short.claims().exp);
    let presented = w.agent.assertion_for(AUD).await.unwrap();
    assert_eq!(presented.split('~').nth(2), Some(fresh.encoded()));
    assert_eq!(w.agent.warranted_audiences(), vec![AUD]);

    // An ordinary grant for the same audience, added later, wins: four
    // objects, verified exactly as before.
    let direct = Warrant::create_v2(
        OWNER,
        AGENT,
        holder_binding("ag.one"),
        AUD,
        vec!["login".into()],
        Duration::days(30),
        &w.owner_config,
        StatusRef { uri: w.srv.status_uri.clone(), idx: 50 },
    )
    .unwrap();
    w.agent.add_grant(direct.encoded(), w.owner_cert.encoded()).unwrap();
    assert!(!w.agent.is_managed_grant(AUD));
    assert_eq!(w.agent.grant_expiry(AUD), Some(direct.claims().exp));
    let four = w.agent.assertion_for(AUD).await.unwrap();
    assert_eq!(four.split('~').count(), 4);
    let verified = AccessPresentation::parse(&four).unwrap().verify(AUD, |iss| w.idp_key(iss)).unwrap();
    assert_eq!((verified.email.as_str(), verified.grantee.as_str()), (OWNER, AGENT));
    assert_eq!(verified.scopes, vec!["login".to_string()]);

    // And the managed grant, added again, wins back.
    w.agent.add_managed_grant(&fresh_bundle).unwrap();
    assert_eq!(w.agent.assertion_for(AUD).await.unwrap().split('~').count(), 7);
}

// ---- JS -> Rust ------------------------------------------------------------

/// A chain the JS SDK built (AgentManager.signRecord / bundleFor,
/// DeviceAgent.addManagedGrant / assertionFor) verifies in browserid-core.
/// `sdk/agent/managed.test.mjs` fails if what the SDK signs today drifts
/// from this file.
#[test]
fn a_js_built_chain_verifies_in_core() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../sdk/agent/test-vectors/managed-chain-v1.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let s = |x: &Value| x.as_str().unwrap().to_string();
    let (audience, at) = (s(&v["audience"]), v["at"].as_i64().unwrap());
    let presentation = s(&v["presentation"]);

    let chain = ChainPresentation::parse(&presentation).expect("core reads the JS bundle by type");
    assert_eq!(chain.links.len(), 1);
    assert_eq!(chain.encode(), presentation);
    assert_eq!(presentation.split('~').skip(2).collect::<Vec<_>>().join("~"), s(&v["managed_grant"]));

    let idp = |iss: &str| -> browserid_core::Result<PublicKey> {
        PublicKey::parse(v["issuers"][iss].as_str().unwrap_or_else(|| panic!("unexpected issuer {iss}")))
    };
    let registry = |host: &str, uri: &str| -> browserid_core::Result<PublicKey> {
        assert_eq!(host, v["registry"]["host"]);
        assert_eq!(uri, v["registry"]["status_uri"]);
        PublicKey::parse(v["registry"]["key"].as_str().unwrap())
    };
    let verified = chain
        .verify_at(&audience, at, idp, registry)
        .expect("core verifies the chain the JS SDK built");

    let e = &v["expect"];
    assert_eq!(verified.owner(), e["owner"]);
    assert_eq!(verified.actor(), e["actor"]);
    assert_eq!(verified.manager(), e["manager"].as_str());
    assert_eq!(serde_json::to_value(verified.scope_entries()).unwrap(), e["scopes"]);
    assert_eq!(serde_json::to_value(&verified.links[0].registration_status).unwrap(), e["registration_status"]);
    // The record's parent is the hash core computes over the grant as presented.
    assert_eq!(chain.links[0].record.claims().parent, object_hash(chain.warrant.encoded()));

    // Not vacuous: the same chain fails for another audience, after the
    // record's life, and under another registry key.
    assert!(chain.verify_at("https://other.example", at, idp, registry).is_err());
    assert!(chain.verify_at(&audience, at + 25 * 3600, idp, registry).is_err());
    let wrong = |_: &str, _: &str| -> browserid_core::Result<PublicKey> { idp("owner.example") };
    assert!(chain.verify_at(&audience, at, idp, wrong).is_err());
}
