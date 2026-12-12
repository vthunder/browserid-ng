//! Managed agents (docs/plans/2026-12-12-managed-agents-build-plan.md,
//! stage 1): the two objects, the presentation read by type, chain
//! verification and the narrowing rule.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use browserid_core::chain::{
    carries_manage_agents, check_narrowing, object_hash, AgentRecord, AgentRecordClaims,
    AgentRegistration, AgentRegistrationClaims, ChainLink, ChainPresentation, StatusSubject,
    VerifiedChain, MANAGE_AGENTS, MAX_CHAIN_LINKS, TYP_AGENT_RECORD, TYP_AGENT_REGISTRATION,
};
use browserid_core::device::{
    AccessCert, AccessCertClaims, AccessPresentation, Binding, DeviceCert, DeviceCertClaims,
    HolderMatcher, Warrant, WarrantClaims, TYP_ACCESS_CERT, TYP_DEVICE_CERT, TYP_WARRANT_V2,
};
use browserid_core::{
    Assertion, Cap, Error, Holder, KeyPair, PublicKey, Purpose, ScopeEntry, ScopeParams, StatusRef,
};
use serde_json::json;

const IAT: i64 = 1_800_000_000;
const HOUR: i64 = 3_600;
const DAY: i64 = 86_400;
const AT: i64 = IAT + 60;

const OWNER: &str = "dan@owner.example";
const OWNER_IDP: &str = "owner.example";
const MANAGER: &str = "manager@manager.example";
const MANAGER_IDP: &str = "manager.example";
const AGENT: &str = "dan+buyer@agents.example";
const AGENT_IDP: &str = "agents.example";
const REGISTRY: &str = "registry.example";
const STATUS: &str = "https://registry.example/.well-known/browserid-status";
const AUD: &str = "https://rp.example";

fn key(seed: u8) -> KeyPair {
    KeyPair::from_seed(&[seed; 32]).unwrap()
}
fn sref(uri: &str, idx: u64) -> StatusRef {
    StatusRef { uri: uri.into(), idx }
}
fn holder_binding(m: &str) -> browserid_core::BindingSet {
    Binding::Holder { matcher: HolderMatcher::new(m).unwrap() }.into()
}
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

/// Owner, manager and agent each under their own issuer, and a registry.
struct Fx {
    owner_idp: KeyPair,
    manager_idp: KeyPair,
    agent_idp: KeyPair,
    registry: KeyPair,
    owner_config: KeyPair,
    manager_config: KeyPair,
    access: KeyPair,
}

impl Fx {
    fn new() -> Self {
        Self {
            owner_idp: key(1),
            manager_idp: key(2),
            agent_idp: key(3),
            registry: key(4),
            owner_config: key(5),
            manager_config: key(6),
            access: key(7),
        }
    }

    fn access_cert(&self, edit: impl FnOnce(&mut AccessCertClaims)) -> AccessCert {
        let mut c = AccessCertClaims {
            typ: TYP_ACCESS_CERT.into(),
            iss: AGENT_IDP.into(),
            iat: IAT,
            exp: IAT + 24 * HOUR,
            identity: AGENT.into(),
            holder: Holder::new("ag.one").unwrap(),
            access_key: self.access.public_key(),
            status: Some(sref("https://agents.example/status", 7)),
            constraints: None,
        };
        edit(&mut c);
        AccessCert::from_claims(c, &self.agent_idp).unwrap()
    }
    fn assertion(&self) -> Assertion {
        Assertion::create_at(AUD, None, IAT, IAT + 300, &self.access).unwrap()
    }
    fn owner_cert(&self) -> DeviceCert {
        DeviceCert::from_claims(
            DeviceCertClaims {
                typ: TYP_DEVICE_CERT.into(),
                iss: OWNER_IDP.into(),
                iat: IAT,
                exp: IAT + 90 * DAY,
                purpose: Purpose::Authorization,
                holder: Holder::new("br.main").unwrap(),
                identities: vec![OWNER.into()],
                public_key: self.owner_config.public_key(),
                status: Some(sref("https://owner.example/status", 2)),
                managed: None,
                constraints: None,
                prov: None,
            },
            &self.owner_idp,
        )
        .unwrap()
    }
    fn manager_cert(&self, edit: impl FnOnce(&mut DeviceCertClaims)) -> DeviceCert {
        let mut c = DeviceCertClaims {
            typ: TYP_DEVICE_CERT.into(),
            iss: MANAGER_IDP.into(),
            iat: IAT,
            exp: IAT + 90 * DAY,
            purpose: Purpose::Authorization,
            holder: Holder::new("mg.main").unwrap(),
            identities: vec![MANAGER.into()],
            public_key: self.manager_config.public_key(),
            status: Some(sref("https://manager.example/status", 3)),
            managed: None,
            constraints: None,
            prov: None,
        };
        edit(&mut c);
        DeviceCert::from_claims(c, &self.manager_idp).unwrap()
    }
    /// The manager grant: owner to manager, passable.
    fn grant(&self, edit: impl FnOnce(&mut WarrantClaims)) -> Warrant {
        let mut c = WarrantClaims {
            typ: TYP_WARRANT_V2.into(),
            iat: IAT,
            exp: IAT + 90 * DAY,
            grantor: OWNER.into(),
            grantee: MANAGER.into(),
            holder: None,
            binding: Some(holder_binding("mg.*")),
            audience: AUD.into(),
            scopes: vec![MANAGE_AGENTS.into(), "sign:sbo:post".into(), capped("contract:deal", "100.00")],
            status: Some(sref(STATUS, 42)),
            unknown: Default::default(),
        };
        edit(&mut c);
        Warrant::from_claims(c, &self.owner_config).unwrap()
    }
    fn registration(&self, edit: impl FnOnce(&mut AgentRegistrationClaims)) -> AgentRegistration {
        let mut c = AgentRegistrationClaims {
            typ: TYP_AGENT_REGISTRATION.into(),
            iss: REGISTRY.into(),
            grantor: OWNER.into(),
            manager: MANAGER.into(),
            grantee: AGENT.into(),
            status: sref(STATUS, 77),
            iat: IAT,
        };
        edit(&mut c);
        AgentRegistration::from_claims(c, &self.registry).unwrap()
    }
    fn record_claims(&self, grant: &Warrant) -> AgentRecordClaims {
        AgentRecordClaims {
            typ: TYP_AGENT_RECORD.into(),
            iat: IAT,
            exp: IAT + 24 * HOUR,
            grantor: OWNER.into(),
            manager: MANAGER.into(),
            grantee: AGENT.into(),
            binding: holder_binding("ag.*"),
            audience: AUD.into(),
            scopes: vec!["sign:sbo:post".into(), capped("contract:deal", "50.00")],
            parent: object_hash(grant.encoded()),
            status: sref(STATUS, 77),
        }
    }
    fn record(&self, grant: &Warrant, edit: impl FnOnce(&mut AgentRecordClaims)) -> AgentRecord {
        let mut c = self.record_claims(grant);
        edit(&mut c);
        AgentRecord::from_claims(c, &self.manager_config).unwrap()
    }

    /// A chain under `grant`, with the record edited before signing.
    fn chain_with(&self, grant: Warrant, edit: impl FnOnce(&mut AgentRecordClaims)) -> ChainPresentation {
        ChainPresentation {
            access_cert: self.access_cert(|_| {}),
            assertion: self.assertion(),
            links: vec![ChainLink {
                record: self.record(&grant, edit),
                config_cert: self.manager_cert(|_| {}),
                registration: self.registration(|_| {}),
            }],
            warrant: grant,
            config_cert: self.owner_cert(),
        }
    }
    /// The valid seven objects.
    fn chain(&self) -> ChainPresentation {
        self.chain_with(self.grant(|_| {}), |_| {})
    }

    fn idp(&self, iss: &str) -> browserid_core::Result<PublicKey> {
        match iss {
            OWNER_IDP => Ok(self.owner_idp.public_key()),
            MANAGER_IDP => Ok(self.manager_idp.public_key()),
            AGENT_IDP => Ok(self.agent_idp.public_key()),
            other => Err(Error::InvalidKey(format!("no issuer {other}"))),
        }
    }
    fn registry_key(&self, host: &str, uri: &str) -> browserid_core::Result<PublicKey> {
        if host == REGISTRY && uri == STATUS {
            Ok(self.registry.public_key())
        } else {
            Err(Error::InvalidKey(format!("no status-list key for {host} {uri}")))
        }
    }
    fn verify(&self, p: &ChainPresentation) -> browserid_core::Result<VerifiedChain> {
        p.verify_at(AUD, AT, |iss| self.idp(iss), |host, uri| self.registry_key(host, uri))
    }
    /// The presentation is refused, and the reason names `needle`.
    #[track_caller]
    fn refused(&self, p: &ChainPresentation, needle: &str) {
        match self.verify(p) {
            Ok(_) => panic!("verified; expected a refusal naming {needle:?}"),
            Err(e) => assert!(e.to_string().contains(needle), "refused with {e}, expected {needle:?}"),
        }
    }
}

#[track_caller]
fn parse_refused(s: &str, needle: &str) {
    match ChainPresentation::parse(s) {
        Ok(_) => panic!("parsed; expected a refusal naming {needle:?}"),
        Err(e) => assert!(e.to_string().contains(needle), "refused with {e}, expected {needle:?}"),
    }
}

fn with_mode(scope: &str) -> ScopeEntry {
    ScopeEntry::Parameterized(ScopeParams {
        scope: scope.into(),
        mode: Some(browserid_core::ScopeMode::Prompt),
        cap: None,
        counterparties: None,
        max_duration: None,
        min_reputation: None,
    })
}

// ---------------------------------------------------------------------------
// Alignment with the spec text (§5, §6.1, §6.6).
// ---------------------------------------------------------------------------

#[test]
fn the_roots_marker_must_be_bare() {
    let f = Fx::new();
    for marker in [with_mode(MANAGE_AGENTS), capped(MANAGE_AGENTS, "5")] {
        let p = f.chain_with(f.grant(|c| c.scopes[0] = marker.clone()), |_| {});
        f.refused(&p, "manager grant: manage:agents must be bare");
        // a parameterized marker beside a bare one is refused too
        let p = f.chain_with(f.grant(|c| c.scopes.push(marker.clone())), |_| {});
        f.refused(&p, "manager grant: manage:agents must be bare");
    }
    // The object form with no parameter is the bare entry.
    let enc = f.grant(|_| {}).encoded().to_string();
    let mut v: serde_json::Value =
        serde_json::from_slice(&B64.decode(enc.split('.').nth(1).unwrap()).unwrap()).unwrap();
    v["scopes"][0] = json!({"scope": MANAGE_AGENTS});
    let grant = Warrant::parse(&raw_jws(&v, &f.owner_config)).unwrap();
    f.verify(&f.chain_with(grant, |_| {})).unwrap();
}

#[test]
fn registration_iss_is_the_host_of_status_uri_and_there_is_no_exp() {
    let f = Fx::new();
    let mut p = f.chain();
    p.links[0].registration = f.registration(|c| c.iss = "elsewhere.example".into());
    f.refused(&p, "agent registration: iss is not the host of status.uri");
    parse_refused(&p.encode(), "agent registration: iss is not the host of status.uri");
    assert!(AgentRegistration::create("elsewhere.example", OWNER, MANAGER, AGENT, sref(STATUS, 1), &f.registry).is_err());
    // port and case do not matter; userinfo and a non-http scheme do
    let ok = |iss: &str, uri: &str| {
        AgentRegistration::create(iss, OWNER, MANAGER, AGENT, sref(uri, 1), &f.registry).is_ok()
    };
    assert!(ok("localhost", "http://localhost:3000/.well-known/browserid-status"));
    assert!(ok("Registry.Example", STATUS));
    assert!(!ok("registry.example", "https://registry.example@evil.example/status"));
    assert!(!ok("registry.example", "ftp://registry.example/status"));
    assert!(!ok("registry.example", "https://registry.example.evil.example/status"));

    // Old registrations stay valid: only `iat <= now + skew` is judged.
    let mut p = f.chain();
    p.links[0].registration = f.registration(|c| c.iat = IAT - 400 * DAY);
    f.verify(&p).unwrap();
    p.links[0].registration = f.registration(|c| c.iat = AT + 300);
    f.verify(&p).unwrap();
    p.links[0].registration = f.registration(|c| c.iat = AT + 301);
    f.refused(&p, "agent registration: issued in the future");
}

#[test]
fn grantee_must_differ_from_grantor_but_may_be_the_manager() {
    let f = Fx::new();
    // registration
    let mut p = f.chain();
    p.links[0].registration = f.registration(|c| c.grantee = OWNER.into());
    f.refused(&p, "agent registration: the grantor's own address cannot be a managed agent");
    assert!(AgentRegistration::create(REGISTRY, OWNER, MANAGER, OWNER, sref(STATUS, 1), &f.registry).is_err());
    // agent record
    let p = f.chain_with(f.grant(|_| {}), |c| c.grantee = OWNER.into());
    f.refused(&p, "agent record: the grantor's own address cannot be a managed agent");

    // The manager as its own agent is allowed.
    let mut p = f.chain_with(f.grant(|_| {}), |c| c.grantee = MANAGER.into());
    p.links[0].registration = f.registration(|c| c.grantee = MANAGER.into());
    p.access_cert = f.access_cert(|c| c.identity = MANAGER.into());
    let v = f.verify(&p).unwrap();
    assert_eq!((v.actor(), v.manager()), (MANAGER, Some(MANAGER)));
}

#[test]
fn with_a_link_the_root_is_exact_and_bound_by_one_holder_entry() {
    let f = Fx::new();
    let holder = |m: &str| Binding::Holder { matcher: HolderMatcher::new(m).unwrap() };
    // a matcher grantee
    let p = f.chain_with(f.grant(|c| c.grantee = "*@manager.example".into()), |_| {});
    f.refused(&p, "manager grant: a record without an exact grantee cannot be passed on");
    // a requester entry, two holder entries (self-grant shapes, grantee the owner)
    for binding in [
        vec![holder("mg.*"), Binding::Requester { origin: "https://rp.example".into() }],
        vec![holder("mg.*"), holder("mg.main")],
        vec![Binding::Requester { origin: "https://rp.example".into() }],
    ] {
        let p = f.chain_with(f.grant(|c| c.binding = Some(binding.clone().into())), |_| {});
        f.refused(&p, "manager grant: only a record bound by exactly one holder entry can be passed on");
    }
    // the assertion must not carry req_origin
    let mut p = f.chain();
    p.assertion =
        Assertion::create_at(AUD, Some("https://rp.example"), IAT, IAT + 300, &f.access).unwrap();
    f.refused(&p, "assertion: req_origin stamped but neither record has a requester entry");
}

#[test]
fn without_a_link_the_marker_changes_nothing() {
    let f = Fx::new();
    // The manager presents its own grant: with a bare marker, a marker with
    // a parameter, an as: scope beside it, and with none of them.
    let scopes: [Vec<ScopeEntry>; 4] = [
        vec![MANAGE_AGENTS.into(), "sign:sbo:post".into()],
        vec![with_mode(MANAGE_AGENTS), "sign:sbo:post".into()],
        vec![MANAGE_AGENTS.into(), "as:dan@owner.example".into(), "sign:sbo:post".into()],
        vec!["sign:sbo:post".into()],
    ];
    for s in scopes {
        let p = AccessPresentation {
            access_cert: AccessCert::from_claims(
                AccessCertClaims {
                    typ: TYP_ACCESS_CERT.into(),
                    iss: MANAGER_IDP.into(),
                    iat: IAT,
                    exp: IAT + 24 * HOUR,
                    identity: MANAGER.into(),
                    holder: Holder::new("mg.main").unwrap(),
                    access_key: f.access.public_key(),
                    status: None,
                    constraints: None,
                },
                &f.manager_idp,
            )
            .unwrap(),
            assertion: f.assertion(),
            warrant: f.grant(|c| c.scopes = s.clone()),
            config_cert: f.owner_cert(),
        };
        let old = p.verify_at(AUD, AT, |i| f.idp(i)).unwrap();
        let new = f.verify(&ChainPresentation::parse(&p.encode()).unwrap()).unwrap();
        assert_eq!(format!("{:?}", new.access), format!("{old:?}"));
        // the marker is reported like any other entry
        assert_eq!(new.scope_entries(), s.as_slice());
        assert_eq!(new.manager(), None);
    }
}

#[test]
fn narrowing_equal_passes_unequal_needs_an_order() {
    let cap = |amount: &str, currency: &str| {
        ScopeEntry::Parameterized(ScopeParams {
            scope: "pay:x".into(),
            mode: None,
            cap: Some(Cap { amount: amount.into(), currency: currency.into(), window: None }),
            counterparties: None,
            max_duration: None,
            min_reputation: None,
        })
    };
    // Equal passes even where the order cannot be evaluated.
    let odd = [cap("twenty", "USD")];
    assert!(check_narrowing(&odd, &odd).is_ok());
    // ...and beside it the child may add a parameter of its own.
    let mut tighter = odd[0].clone();
    if let ScopeEntry::Parameterized(p) = &mut tighter {
        p.max_duration = Some("P1D".into());
    }
    assert!(check_narrowing(&[tighter], &odd).is_ok());
    // Equal by value, not by spelling: "20" and "20.00" go to the order.
    assert!(check_narrowing(&[cap("20", "USD")], &[cap("20.00", "USD")]).is_ok());
    // Unequal with no evaluable order: refused, either way round.
    assert!(check_narrowing(&[cap("1", "USD")], &odd).is_err());
    assert!(check_narrowing(&[cap("ten", "USD")], &[cap("20", "USD")]).is_err());
    assert!(check_narrowing(&[cap("1", "EUR")], &[cap("20", "USD")]).is_err());
    // Unequal with an order.
    assert!(check_narrowing(&[cap("19.99", "USD")], &[cap("20", "USD")]).is_ok());
    assert!(check_narrowing(&[cap("20.01", "USD")], &[cap("20", "USD")]).is_err());
    // mode: prompt on the parent must stay; the child may add it.
    assert!(check_narrowing(&[with_mode("s")], &[with_mode("s")]).is_ok());
    assert!(check_narrowing(&["s".into()], &[with_mode("s")]).is_err());
    assert!(check_narrowing(&[with_mode("s")], &["s".into()]).is_ok());
}

#[test]
fn record_scopes_are_required_and_parent_is_over_the_bytes_presented() {
    use sha2::{Digest, Sha256};
    let f = Fx::new();
    let grant = f.grant(|_| {});
    // `scopes` absent, and empty
    let mut v = serde_json::to_value(f.record_claims(&grant)).unwrap();
    v.as_object_mut().unwrap().remove("scopes");
    assert!(AgentRecord::parse(&raw_jws(&v, &f.manager_config)).is_err());
    v["scopes"] = json!([]);
    assert!(AgentRecord::parse(&raw_jws(&v, &f.manager_config))
        .unwrap_err()
        .to_string()
        .contains("at least one scope"));

    // sha256:<unpadded base64url> over the compact JWS as presented.
    let want = format!("sha256:{}", B64.encode(Sha256::digest(grant.encoded().as_bytes())));
    assert_eq!(object_hash(grant.encoded()), want);
    assert!(!want.contains('='));
    // padded, standard-alphabet and short forms are not well-formed
    for parent in [format!("{want}="), want.replace(['-', '_'], "+"), "sha256:AAAA".to_string(), want[7..].to_string()] {
        if parent == want {
            continue; // this hash happened to have no - or _
        }
        let p = f.chain_with(f.grant(|_| {}), |c| c.parent = parent.clone());
        f.refused(&p, "agent record: parent must be sha256:<base64url>");
    }
    // The same claims signed again are other bytes: the record names one.
    let again = Warrant::from_claims(grant.claims().clone(), &key(9)).unwrap();
    assert_ne!(object_hash(again.encoded()), want);
}

fn raw_jws(claims: &serde_json::Value, key: &KeyPair) -> String {
    let h = B64.encode(r#"{"alg":"ML-DSA-44","typ":"JWT"}"#);
    let c = B64.encode(claims.to_string());
    let msg = format!("{h}.{c}");
    let sig = B64.encode(key.sign(msg.as_bytes()));
    format!("{msg}.{sig}")
}

// ---------------------------------------------------------------------------
// The valid chain.
// ---------------------------------------------------------------------------

#[test]
fn seven_objects_verify_and_report_owner_agent_manager_and_scopes() {
    let f = Fx::new();
    let p = f.chain();
    let enc = p.encode();
    assert_eq!(enc.split('~').count(), 7);

    let parsed = ChainPresentation::parse(&enc).unwrap();
    assert_eq!(parsed.links.len(), 1);
    assert_eq!(parsed.encode(), enc);

    let v = f.verify(&parsed).unwrap();
    assert_eq!(v.owner(), OWNER);
    assert_eq!(v.actor(), AGENT);
    assert_eq!(v.manager(), Some(MANAGER));
    assert_eq!(v.access.email, OWNER);
    assert_eq!(v.access.grantee, AGENT);
    assert_eq!(v.access.issuer, OWNER_IDP);
    assert_eq!(v.access.grantee_issuer, AGENT_IDP);
    assert_eq!(v.access.holder.as_str(), "ag.one");
    assert_eq!(v.access.req_origin, None);
    // The innermost record's entries, verbatim: not the grant's.
    assert_eq!(v.scope_entries(), p.links[0].record.claims().scopes.as_slice());
    assert_eq!(v.access.scopes, vec!["sign:sbo:post".to_string(), "contract:deal".to_string()]);
    assert_eq!(v.scope_entries()[1].cap().unwrap().amount, "50.00");
    assert!(!carries_manage_agents(v.scope_entries()));

    assert_eq!(v.links.len(), 1);
    assert_eq!(v.links[0].manager, MANAGER);
    assert_eq!(v.links[0].manager_issuer, MANAGER_IDP);
    assert_eq!(v.links[0].agent, AGENT);
    assert_eq!(v.links[0].registry, REGISTRY);

    // Every status ref the caller owes a check: five of them.
    let checks: Vec<(StatusSubject, Option<StatusRef>)> =
        v.status_checks().into_iter().map(|c| (c.subject, c.status)).collect();
    assert_eq!(
        checks,
        vec![
            (StatusSubject::AccessCert, Some(sref("https://agents.example/status", 7))),
            (StatusSubject::ManagerConfigCert, Some(sref("https://manager.example/status", 3))),
            (StatusSubject::Registration, Some(sref(STATUS, 77))),
            (StatusSubject::Warrant, Some(sref(STATUS, 42))),
            (StatusSubject::ConfigCert, Some(sref("https://owner.example/status", 2))),
        ]
    );
}

#[test]
fn create_helpers_build_a_chain_that_verifies() {
    let f = Fx::new();
    let grant = Warrant::create_v2(
        OWNER,
        MANAGER,
        Binding::Holder { matcher: HolderMatcher::new("mg.*").unwrap() },
        AUD,
        vec![MANAGE_AGENTS.into(), "sign:sbo:post".into()],
        chrono::Duration::days(30),
        &f.owner_config,
        sref(STATUS, 42),
    )
    .unwrap();
    let registration =
        AgentRegistration::create(REGISTRY, OWNER, MANAGER, AGENT, sref(STATUS, 77), &f.registry).unwrap();
    let record = AgentRecord::create(
        &grant,
        &registration,
        HolderMatcher::new("ag.one").unwrap(),
        vec!["sign:sbo:post".into()],
        chrono::Duration::hours(1),
        &f.manager_config,
    )
    .unwrap();
    assert_eq!(record.claims().parent, object_hash(grant.encoded()));
    assert_eq!(record.claims().status, registration.claims().status);

    let now = chrono::Utc::now().timestamp();
    let ac = AccessCert::create(
        AGENT_IDP,
        AGENT,
        Holder::new("ag.one").unwrap(),
        &f.access.public_key(),
        chrono::Duration::hours(1),
        &f.agent_idp,
        None,
    )
    .unwrap();
    let mut owner_cert = f.owner_cert();
    let mut manager_cert = f.manager_cert(|_| {});
    for (cert, k) in [(&mut owner_cert, &f.owner_idp), (&mut manager_cert, &f.manager_idp)] {
        let mut c = cert.claims().clone();
        c.iat = now;
        c.exp = now + DAY;
        *cert = DeviceCert::from_claims(c, k).unwrap();
    }
    let p = ChainPresentation {
        access_cert: ac,
        assertion: Assertion::create(AUD, chrono::Duration::minutes(2), &f.access).unwrap(),
        links: vec![ChainLink { record, config_cert: manager_cert, registration }],
        warrant: grant,
        config_cert: owner_cert,
    };
    let v = ChainPresentation::parse(&p.encode())
        .unwrap()
        .verify(AUD, |iss| f.idp(iss), |h, u| f.registry_key(h, u))
        .unwrap();
    assert_eq!((v.owner(), v.actor(), v.manager()), (OWNER, AGENT, Some(MANAGER)));

    // The helper refuses what verification would refuse.
    let reg = |s: StatusRef| AgentRegistration::create(REGISTRY, OWNER, MANAGER, AGENT, s, &f.registry).unwrap();
    let mk = |g: &Warrant, r: &AgentRegistration, scopes: Vec<ScopeEntry>| {
        AgentRecord::create(g, r, HolderMatcher::new("ag.one").unwrap(), scopes, chrono::Duration::hours(1), &f.manager_config)
    };
    let g = &p.warrant;
    assert!(mk(g, &reg(sref(STATUS, 77)), vec!["tool:other".into()]).is_err());
    assert!(mk(g, &reg(sref(STATUS, 77)), vec![MANAGE_AGENTS.into()]).is_err());
    assert!(mk(g, &reg(sref(STATUS, 77)), vec![]).is_err());
    let elsewhere = AgentRegistration::create("elsewhere.example", OWNER, MANAGER, AGENT, sref("https://elsewhere.example/status", 77), &f.registry).unwrap();
    assert!(mk(g, &elsewhere, vec!["sign:sbo:post".into()]).is_err());
    assert!(mk(&f.grant(|c| c.scopes = vec!["sign:sbo:post".into()]), &reg(sref(STATUS, 77)), vec!["sign:sbo:post".into()]).is_err());
}

// ---------------------------------------------------------------------------
// Four objects are unchanged.
// ---------------------------------------------------------------------------

#[test]
fn four_objects_parse_and_verify_exactly_as_before() {
    let f = Fx::new();
    // An as-you bundle for the owner, and the manager presenting its own grant.
    let as_you = AccessPresentation {
        access_cert: AccessCert::from_claims(
            AccessCertClaims {
                typ: TYP_ACCESS_CERT.into(),
                iss: OWNER_IDP.into(),
                iat: IAT,
                exp: IAT + 24 * HOUR,
                identity: OWNER.into(),
                holder: Holder::new("br.main").unwrap(),
                access_key: f.access.public_key(),
                status: Some(sref("https://owner.example/status", 9)),
                constraints: None,
            },
            &f.owner_idp,
        )
        .unwrap(),
        assertion: f.assertion(),
        warrant: f.grant(|c| {
            c.grantee = OWNER.into();
            c.binding = Some(holder_binding("br.*"));
            c.scopes = vec!["tool:read".into(), capped("pay:usd", "20.00")];
        }),
        config_cert: f.owner_cert(),
    };
    let managers_own = AccessPresentation {
        access_cert: f.access_cert(|c| {
            c.iss = MANAGER_IDP.into();
            c.identity = MANAGER.into();
            c.holder = Holder::new("mg.main").unwrap();
        }),
        assertion: f.assertion(),
        warrant: f.grant(|_| {}),
        config_cert: f.owner_cert(),
    };
    // (the manager's access cert above is signed by the agent issuer's key:
    // serve that key for the manager's issuer in this case)
    for (p, manager_case) in [(as_you, false), (managers_own, true)] {
        let enc = p.encode();
        let idp = |iss: &str| {
            if manager_case && iss == MANAGER_IDP {
                Ok(f.agent_idp.public_key())
            } else {
                f.idp(iss)
            }
        };
        let old = AccessPresentation::parse(&enc).unwrap().verify_at(AUD, AT, idp).unwrap();

        let parsed = ChainPresentation::parse(&enc).unwrap();
        assert!(parsed.links.is_empty());
        assert_eq!(parsed.encode(), enc);
        assert_eq!(ChainPresentation::from(p).encode(), enc);
        let new = parsed
            .verify_at(AUD, AT, idp, |_, _| -> browserid_core::Result<PublicKey> {
                panic!("no registry key is needed without a link")
            })
            .unwrap();
        assert_eq!(format!("{:?}", new.access), format!("{old:?}"));
        assert!(new.links.is_empty());
        assert_eq!(new.manager(), None);
        assert_eq!(new.owner(), old.email);
        assert_eq!(new.actor(), old.grantee);
        let checks = new.status_checks();
        assert_eq!(checks.len(), 3);
        assert_eq!(checks[0].status, old.access_status);
        assert_eq!(checks[1].status, old.warrant_status);
        assert_eq!(checks[2].status, old.config_status);
    }

    // A four-object refusal is the old refusal.
    let bad = ChainPresentation::from(AccessPresentation {
        access_cert: f.access_cert(|_| {}),
        assertion: f.assertion(),
        warrant: f.grant(|_| {}),
        config_cert: f.owner_cert(),
    });
    let new = f.verify(&bad).unwrap_err().to_string();
    let old = bad.as_access_presentation().unwrap().verify_at(AUD, AT, |i| f.idp(i)).unwrap_err().to_string();
    assert_eq!(new, old);
    assert!(new.contains("grantee != access identity"));
}

#[test]
fn the_four_object_parser_still_refuses_seven() {
    let f = Fx::new();
    assert!(AccessPresentation::parse(&f.chain().encode()).is_err());
}

// ---------------------------------------------------------------------------
// The grammar.
// ---------------------------------------------------------------------------

#[test]
fn wrong_order_is_refused() {
    let f = Fx::new();
    let enc = f.chain().encode();
    let p: Vec<&str> = enc.split('~').collect();
    let join = |idx: &[usize]| idx.iter().map(|i| p[*i]).collect::<Vec<_>>().join("~");

    // registration before the link's config cert
    parse_refused(&join(&[0, 1, 2, 4, 3, 5, 6]), "expected a config cert after the agent record, found an agent registration");
    // the link after the root
    parse_refused(&join(&[0, 1, 5, 6, 2, 3, 4]), "expected the end after the root's config cert, found an agent record");
    // assertion and access cert swapped
    parse_refused(&join(&[1, 0, 2, 3, 4, 5, 6]), "expected an access cert first, found an assertion");
    // root's warrant and config cert swapped
    parse_refused(&join(&[0, 1, 2, 3, 4, 6, 5]), "expected a warrant at the root, found a config cert");
    // a link without its registration
    parse_refused(&join(&[0, 1, 2, 3, 5, 6]), "expected an agent registration after the link's config cert, found a warrant");
    // a registration with no record
    parse_refused(&join(&[0, 1, 4, 5, 6]), "expected a warrant at the root, found an agent registration");
    // no root
    parse_refused(&join(&[0, 1, 2, 3, 4]), "expected a warrant at the root, found the end");
    // three objects, five objects, nothing
    parse_refused(&join(&[0, 1, 5]), "expected a config cert after the warrant, found the end");
    parse_refused(&join(&[0, 1, 5, 6, 6]), "expected the end after the root's config cert, found a config cert");
    assert!(ChainPresentation::parse("").is_err());
    assert!(ChainPresentation::parse(&format!("{}~{}~not-a-jws~{}", p[0], p[1], p[6])).is_err());
}

#[test]
fn unknown_typ_is_refused() {
    let f = Fx::new();
    let enc = f.chain().encode();
    let mut p: Vec<String> = enc.split('~').map(str::to_string).collect();
    let stranger = raw_jws(&json!({"typ": "browserid-host-cert-v1", "iat": IAT}), &f.registry);
    // in place of the registration
    let mut swapped = p.clone();
    swapped[4] = stranger.clone();
    parse_refused(&swapped.join("~"), "unknown object type 'browserid-host-cert-v1'");
    // as an extra element
    p.insert(2, stranger);
    parse_refused(&p.join("~"), "unknown object type 'browserid-host-cert-v1'");

    // A record or registration declaring another version is unknown too.
    let rec = raw_jws(&json!({"typ": "browserid-agent-record-v2"}), &f.manager_config);
    let mut q: Vec<&str> = enc.split('~').collect();
    q[2] = &rec;
    parse_refused(&q.join("~"), "unknown object type 'browserid-agent-record-v2'");
    // A typ that is not a string.
    let odd = raw_jws(&json!({"typ": 7}), &f.registry);
    q[2] = &odd;
    parse_refused(&q.join("~"), "typ is not a string");
}

#[test]
fn two_links_are_refused() {
    assert_eq!(MAX_CHAIN_LINKS, 1);
    let f = Fx::new();
    let p = f.chain();
    let enc = p.encode();
    let s: Vec<&str> = enc.split('~').collect();
    let two = [s[0], s[1], s[2], s[3], s[4], s[2], s[3], s[4], s[5], s[6]].join("~");
    parse_refused(&two, "more than 1 link(s)");

    // Built by hand, past the parser: verification refuses it as well.
    let mut built = p;
    built.links.push(built.links[0].clone());
    f.refused(&built, "more than 1 link(s)");
}

// ---------------------------------------------------------------------------
// The record's signature and its joins to the grant.
// ---------------------------------------------------------------------------

#[test]
fn record_signed_by_a_key_that_is_not_the_managers_config_key_is_refused() {
    let f = Fx::new();
    let mut p = f.chain();
    let claims = f.record_claims(&p.warrant);
    // the agent signs its own record
    p.links[0].record = AgentRecord::from_claims(claims.clone(), &f.access).unwrap();
    assert!(matches!(f.verify(&p), Err(Error::SignatureVerificationFailed)));
    // the owner's config key signs it
    p.links[0].record = AgentRecord::from_claims(claims, &f.owner_config).unwrap();
    assert!(matches!(f.verify(&p), Err(Error::SignatureVerificationFailed)));

    // The link's config cert must be an authorization cert, authoritative
    // for the record's manager, under the manager's issuer.
    let mut p = f.chain();
    p.links[0].config_cert = f.manager_cert(|c| c.purpose = Purpose::Authentication);
    f.refused(&p, "manager config cert: not an authorization cert");
    let mut p = f.chain();
    p.links[0].config_cert = f.manager_cert(|c| c.identities = vec!["someone@manager.example".into()]);
    f.refused(&p, "manager config cert: not authorized for the record's manager");
    let mut p = f.chain();
    let c = f.manager_cert(|_| {}).claims().clone();
    p.links[0].config_cert = DeviceCert::from_claims(c, &f.agent_idp).unwrap();
    assert!(f.verify(&p).is_err());
}

#[test]
fn parent_that_is_not_the_hash_of_the_presented_grant_is_refused() {
    let f = Fx::new();
    // A record made under another of the owner's grants to this manager.
    let other = f.grant(|c| c.status = Some(sref(STATUS, 43)));
    let mut p = f.chain();
    p.links[0].record = f.record(&other, |_| {});
    f.refused(&p, "agent record: parent is not the hash of the presented manager grant");

    // A parent that is not a hash at all fails the shape rule.
    let p = f.chain_with(f.grant(|_| {}), |c| c.parent = "the-grant".into());
    f.refused(&p, "agent record: parent must be sha256:<base64url>");
    assert!(ChainPresentation::parse(&p.encode()).is_err());
}

#[test]
fn grantor_mismatch_between_record_and_grant_is_refused() {
    let f = Fx::new();
    let p = f.chain_with(f.grant(|_| {}), |c| c.grantor = "eve@owner.example".into());
    f.refused(&p, "agent record: grantor is not the manager grant's");
}

#[test]
fn manager_mismatch_between_record_and_grant_is_refused() {
    let f = Fx::new();
    const OTHER: &str = "other@manager.example";
    // The signing cert speaks for both identities; the grant names one.
    let mut p = f.chain_with(f.grant(|_| {}), |c| c.manager = OTHER.into());
    p.links[0].config_cert = f.manager_cert(|c| c.identities = vec![MANAGER.into(), OTHER.into()]);
    p.links[0].registration = f.registration(|c| c.manager = OTHER.into());
    f.refused(&p, "agent record: manager is not the manager grant's grantee");
}

#[test]
fn audience_mismatch_between_record_and_grant_is_refused() {
    let f = Fx::new();
    let p = f.chain_with(f.grant(|_| {}), |c| c.audience = "https://other.example".into());
    f.refused(&p, "agent record: audience is not the manager grant's");

    // Grant and record agree with each other but not with the resource.
    let p = f.chain_with(f.grant(|c| c.audience = "https://other.example".into()), |c| {
        c.audience = "https://other.example".into()
    });
    f.refused(&p, "agent record: audience mismatch");
}

// ---------------------------------------------------------------------------
// The registration.
// ---------------------------------------------------------------------------

#[test]
fn registration_for_a_different_agent_manager_or_grantor_is_refused() {
    let f = Fx::new();
    let mut p = f.chain();
    p.links[0].registration = f.registration(|c| c.grantee = "dan+other@agents.example".into());
    f.refused(&p, "agent registration: grantee is not the agent record's");

    p.links[0].registration = f.registration(|c| c.manager = "other@manager.example".into());
    f.refused(&p, "agent registration: manager is not the agent record's");

    p.links[0].registration = f.registration(|c| c.grantor = "eve@owner.example".into());
    f.refused(&p, "agent registration: grantor is not the agent record's");
}

#[test]
fn registration_status_uri_differing_from_the_grants_is_refused() {
    let f = Fx::new();
    let elsewhere = "https://manager.example/status";
    let mut p = f.chain_with(f.grant(|_| {}), |c| c.status = sref(elsewhere, 77));
    p.links[0].registration = f.registration(|c| {
        c.iss = MANAGER_IDP.into();
        c.status = sref(elsewhere, 77);
    });
    f.refused(&p, "agent registration: status.uri is not the manager grant's");

    // The object's own check, in the style of StatusListToken::verify_issuer.
    let reg = f.registration(|_| {});
    let keys = browserid_core::IssuerKeys::single(f.registry.public_key()).unwrap();
    reg.verify_issuer(&keys, STATUS).unwrap();
    assert!(reg.verify_issuer(&keys, elsewhere).unwrap_err().to_string().contains("status.uri is"));
}

#[test]
fn registration_not_signed_by_the_status_list_key_is_refused() {
    let f = Fx::new();
    let mut p = f.chain();
    // The manager signs its own registration.
    let claims = f.registration(|_| {}).claims().clone();
    p.links[0].registration = AgentRegistration::from_claims(claims, &f.manager_idp).unwrap();
    assert!(f.verify(&p).is_err());

    // Post-dated.
    let mut p = f.chain();
    p.links[0].registration = f.registration(|c| c.iat = AT + 301);
    f.refused(&p, "agent registration: issued in the future");
}

#[test]
fn record_status_differing_from_the_registrations_is_refused() {
    let f = Fx::new();
    let p = f.chain_with(f.grant(|_| {}), |c| c.status = sref(STATUS, 78));
    f.refused(&p, "agent record: status is not the registration's");
}

// ---------------------------------------------------------------------------
// Narrowing and the marker.
// ---------------------------------------------------------------------------

#[test]
fn scope_not_in_the_parent_is_refused() {
    let f = Fx::new();
    let p = f.chain_with(f.grant(|_| {}), |c| c.scopes.push("tool:read".into()));
    f.refused(&p, "agent record: scope 'tool:read' is not in the manager grant");
}

#[test]
fn looser_parameter_than_the_parent_is_refused() {
    let f = Fx::new();
    // a higher cap
    let p = f.chain_with(f.grant(|_| {}), |c| c.scopes = vec![capped("contract:deal", "100.01")]);
    f.refused(&p, "agent record: scope 'contract:deal' is looser than in the manager grant");
    // the parent's parameter dropped
    let p = f.chain_with(f.grant(|_| {}), |c| c.scopes = vec!["contract:deal".into()]);
    f.refused(&p, "agent record: scope 'contract:deal' is looser than in the manager grant");

    // Equal is allowed, and the child may add a parameter the parent lacks.
    let p = f.chain_with(f.grant(|_| {}), |c| {
        c.scopes = vec![capped("contract:deal", "100.00"), capped("sign:sbo:post", "5")]
    });
    f.verify(&p).unwrap();

    // The rule on its own.
    let parent = [ScopeEntry::from(MANAGE_AGENTS), capped("pay:usd", "20.00"), "tool:read".into()];
    assert!(check_narrowing(&[capped("pay:usd", "20")], &parent).is_ok());
    assert!(check_narrowing(&["tool:read".into()], &parent).is_ok());
    assert!(check_narrowing(&[], &parent).is_ok());
    assert!(check_narrowing(&[capped("pay:usd", "20.01")], &parent).is_err());
    assert!(check_narrowing(&["pay:usd".into()], &parent).is_err());
    assert!(check_narrowing(&["tool:write".into()], &parent).is_err());
    assert!(check_narrowing(&[MANAGE_AGENTS.into()], &parent).is_err());
}

#[test]
fn the_marker_in_the_record_is_refused() {
    let f = Fx::new();
    let p = f.chain_with(f.grant(|_| {}), |c| c.scopes.push(MANAGE_AGENTS.into()));
    f.refused(&p, "agent record: must not carry manage:agents");
    parse_refused(&p.encode(), "agent record: must not carry manage:agents");
    assert!(AgentRecord::parse(p.links[0].record.encoded()).is_err());
}

#[test]
fn a_root_without_the_marker_is_refused() {
    let f = Fx::new();
    let p = f.chain_with(f.grant(|c| c.scopes = vec!["sign:sbo:post".into()]), |c| {
        c.scopes = vec!["sign:sbo:post".into()]
    });
    f.refused(&p, "manager grant: does not carry manage:agents");
}

#[test]
fn a_root_with_an_as_scope_is_refused() {
    let f = Fx::new();
    let p = f.chain_with(f.grant(|c| c.scopes.push("as:dan@owner.example".into())), |_| {});
    f.refused(&p, "manager grant: carries 'as:dan@owner.example': a grant with an as: scope cannot be passed on");
}

// ---------------------------------------------------------------------------
// Time, and the actor's join.
// ---------------------------------------------------------------------------

#[test]
fn an_expired_record_is_refused() {
    let f = Fx::new();
    let p = f.chain_with(f.grant(|_| {}), |c| {
        c.iat = IAT - 2 * HOUR;
        c.exp = IAT - HOUR;
    });
    f.refused(&p, "agent record: expired");
    // A live chain stops verifying the second after the record's `exp`.
    let p = f.chain_with(f.grant(|_| {}), |c| c.exp = IAT + 120);
    f.verify(&p).unwrap();
    let late = p.verify_at(AUD, IAT + 121, |i| f.idp(i), |h, u| f.registry_key(h, u));
    assert!(late.unwrap_err().to_string().contains("agent record: expired"));
}

#[test]
fn access_cert_identity_differing_from_the_records_grantee_is_refused() {
    let f = Fx::new();
    let mut p = f.chain();
    p.access_cert = f.access_cert(|c| c.identity = "dan+seller@agents.example".into());
    f.refused(&p, "agent record: grantee != access identity");

    // The manager cannot present an agent's record as itself.
    let mut p = f.chain();
    p.access_cert = f.access_cert(|c| c.identity = MANAGER.into());
    f.refused(&p, "agent record: grantee != access identity");
}

#[test]
fn holder_not_covered_is_refused() {
    let f = Fx::new();
    // the agent's holder against the record's matcher
    let mut p = f.chain();
    p.access_cert = f.access_cert(|c| c.holder = Holder::new("other.one").unwrap());
    f.refused(&p, "agent record: holder does not match the record's matcher");

    // the manager's holder against the grant's matcher
    let mut p = f.chain();
    p.links[0].config_cert = f.manager_cert(|c| c.holder = Holder::new("elsewhere.main").unwrap());
    f.refused(&p, "manager grant: holder matcher does not cover the manager's holder");
}

// ---------------------------------------------------------------------------
// The record's shape.
// ---------------------------------------------------------------------------

#[test]
fn record_shape_rules() {
    let f = Fx::new();
    let grant = f.grant(|_| {});
    let bad = |edit: &dyn Fn(&mut AgentRecordClaims)| {
        let mut c = f.record_claims(&grant);
        edit(&mut c);
        AgentRecord::parse(AgentRecord::from_claims(c, &f.manager_config).unwrap().encoded())
            .unwrap_err()
            .to_string()
    };
    AgentRecord::parse(f.record(&grant, |_| {}).encoded()).unwrap();

    assert!(bad(&|c| c.typ = TYP_WARRANT_V2.into()).contains("typ"));
    assert!(bad(&|c| c.scopes.clear()).contains("at least one scope"));
    assert!(bad(&|c| c.grantee = "*@agents.example".into()).contains("grantee must be an exact"));
    assert!(bad(&|c| c.grantee = OWNER.into()).contains("cannot be a managed agent"));
    assert!(bad(&|c| c.manager = "manager".into()).contains("manager must be an exact"));
    assert!(bad(&|c| {
        c.binding = vec![
            Binding::Holder { matcher: HolderMatcher::new("ag.*").unwrap() },
            Binding::Holder { matcher: HolderMatcher::new("ag.one").unwrap() },
        ]
        .into()
    })
    .contains("exactly one holder entry"));
    assert!(bad(&|c| c.binding = Binding::Requester { origin: "https://rp.example".into() }.into())
        .contains("exactly one holder entry"));

    // An unknown claim is refused, on both objects.
    let mut v = serde_json::to_value(f.record_claims(&grant)).unwrap();
    v["depth"] = json!(1);
    assert!(AgentRecord::parse(&raw_jws(&v, &f.manager_config)).is_err());
    let mut v = serde_json::to_value(f.registration(|_| {}).claims()).unwrap();
    v["exp"] = json!(IAT + DAY);
    assert!(AgentRegistration::parse(&raw_jws(&v, &f.registry)).is_err());
}

#[test]
fn claim_json_of_both_objects() {
    let f = Fx::new();
    let grant = f.grant(|_| {});
    let rec = f.record(&grant, |_| {});
    let body = |jws: &str| -> serde_json::Value {
        serde_json::from_slice(&B64.decode(jws.split('.').nth(1).unwrap()).unwrap()).unwrap()
    };
    assert_eq!(
        body(rec.encoded()),
        json!({
            "typ": "browserid-agent-record-v1",
            "iat": IAT,
            "exp": IAT + 24 * HOUR,
            "grantor": OWNER,
            "manager": MANAGER,
            "grantee": AGENT,
            "binding": {"kind": "holder", "matcher": "ag.*"},
            "audience": AUD,
            "scopes": ["sign:sbo:post", {"scope": "contract:deal", "cap": {"amount": "50.00", "currency": "USD"}}],
            "parent": object_hash(grant.encoded()),
            "status": {"uri": STATUS, "idx": 77},
        })
    );
    assert!(rec.claims().parent.starts_with("sha256:") && rec.claims().parent.len() == 7 + 43);
    assert_eq!(
        body(f.registration(|_| {}).encoded()),
        json!({
            "typ": "browserid-agent-registration-v1",
            "iss": REGISTRY,
            "grantor": OWNER,
            "manager": MANAGER,
            "grantee": AGENT,
            "status": {"uri": STATUS, "idx": 77},
            "iat": IAT,
        })
    );
    // The registration is issuer-signed: its header names the key.
    let head: serde_json::Value = serde_json::from_slice(
        &B64.decode(f.registration(|_| {}).encoded().split('.').next().unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(head["kid"], json!(f.registry.public_key().key_id()));
}
