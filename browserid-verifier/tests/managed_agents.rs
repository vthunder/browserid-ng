//! Managed agents, stage 2 (docs/plans/2026-12-12-managed-agents-build-plan.md):
//! the hosted verifier reads the seven-object presentation
//! `access_cert~assertion~agent_record~manager_config_cert~registration~manager_grant~owner_config_cert`
//! (spec §6.1), resolves the manager's issuer and the registry's keys, and
//! checks all five status refs fail-closed (§6.3).
//!
//! Discovery is mocked (no DNS, no HTTP); foreign status lists are seeded
//! into the cache as the verifier would hold them after one authenticated
//! fetch.

use std::collections::{HashMap, HashSet};
use std::sync::RwLock;

use browserid_core::chain::{AgentRecord, AgentRegistration, MANAGE_AGENTS};
use browserid_core::device::{AccessCert, Binding, DeviceCert, HolderMatcher, Warrant};
use browserid_core::discovery::SupportDocument;
use browserid_core::{
    Assertion, Cap, Holder, KeyPair, PublicKey, Purpose, ScopeEntry, ScopeParams, StatusList,
    StatusListToken, StatusRef,
};
use browserid_verifier::{
    verify_access_core, verify_access_with_dns, verify_chain_core, Discoverer, FallbackResult,
    StatusCtx, VerifierError,
};
use chrono::Duration;
use serde_json::json;

const AUD: &str = "https://rp.example";
const OWNER: &str = "dan@owner.example";
const MANAGER: &str = "manager@manager.example";
const AGENT: &str = "dan+buyer@agents.example";
const REGISTRY: &str = "registry.example";
/// This deployment's own list in the tests that use one.
const OWN_LIST: &str = "https://browserid.me/.well-known/browserid-status";

// One index per object, so a test can set exactly one bit.
const ACCESS_IDX: u64 = 7;
const MANAGER_CERT_IDX: u64 = 3;
const REGISTRATION_IDX: u64 = 77;
const WARRANT_IDX: u64 = 42;
const OWNER_CERT_IDX: u64 = 2;

fn key(seed: u8) -> KeyPair {
    KeyPair::from_seed(&[seed; 32]).unwrap()
}
fn list_uri(host: &str) -> String {
    format!("https://{host}/.well-known/browserid-status")
}
fn sref(host: &str, idx: u64) -> StatusRef {
    StatusRef { uri: list_uri(host), idx }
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

/// Scripted discovery. `primaries` publish their own key; `bogus` domains
/// fail DNSSEC validation; every other domain resolves to the fallback
/// `browserid.me`, as `FallbackFetcher` does.
struct Mock {
    primaries: HashMap<String, PublicKey>,
    bogus: HashSet<String>,
    fallback: PublicKey,
    /// A primary's DNSSEC `host=`: the provider that serves a hosted primary.
    delegates: HashMap<String, String>,
}

impl Discoverer for Mock {
    fn discover(
        &self,
        domain: &str,
    ) -> impl std::future::Future<Output = Result<FallbackResult, VerifierError>> + Send {
        let doc = |k: &PublicKey| SupportDocument::new().with_discovered_key(k.clone());
        let r = if self.bogus.contains(domain) {
            Err(VerifierError::DnssecValidationFailed { domain: domain.to_string() })
        } else if let Some(k) = self.primaries.get(domain) {
            Ok(FallbackResult {
                document: doc(k),
                authoritative_domain: domain.to_string(),
                is_primary: true,
                serving_host: self.delegates.get(domain).cloned(),
                expires: None,
            })
        } else {
            Ok(FallbackResult {
                document: doc(&self.fallback),
                authoritative_domain: "browserid.me".into(),
                is_primary: false,
                serving_host: None,
                expires: None,
            })
        };
        async move { r }
    }
}

/// Owner, manager and agent each under their own primary, and a registry.
struct World {
    owner_idp: KeyPair,
    manager_idp: KeyPair,
    agent_idp: KeyPair,
    registry: KeyPair,
    fallback: KeyPair,
}

/// What a test varies when it builds a presentation.
struct Build<'a> {
    /// The host whose list carries the warrant's and the registration's bits
    /// (the registration's `iss`), and that list's URI.
    registry_host: &'a str,
    registry_uri: String,
    /// Who signs the registration.
    registry_key: &'a KeyPair,
    /// The manager's config cert: its `iss` and the key that signs it.
    manager_iss: &'a str,
    manager_idp: &'a KeyPair,
    /// The host whose list the manager's config cert names.
    manager_list_host: &'a str,
}

impl World {
    fn new() -> Self {
        Self { owner_idp: key(1), manager_idp: key(2), agent_idp: key(3), registry: key(4), fallback: key(9) }
    }

    fn disc(&self) -> Mock {
        Mock {
            primaries: HashMap::from([
                ("owner.example".to_string(), self.owner_idp.public_key()),
                ("manager.example".to_string(), self.manager_idp.public_key()),
                ("agents.example".to_string(), self.agent_idp.public_key()),
                (REGISTRY.to_string(), self.registry.public_key()),
            ]),
            bogus: HashSet::new(),
            fallback: self.fallback.public_key(),
            delegates: HashMap::new(),
        }
    }

    fn build(&self) -> Build<'_> {
        Build {
            registry_host: REGISTRY,
            registry_uri: list_uri(REGISTRY),
            registry_key: &self.registry,
            manager_iss: "manager.example",
            manager_idp: &self.manager_idp,
            manager_list_host: "manager.example",
        }
    }

    /// The seven objects. The manager grant lets the manager pass on
    /// `sign:sbo:post` and `contract:deal` capped at 100; the agent record
    /// narrows the cap to 50.
    fn chain(&self, b: &Build) -> String {
        let (access, owner_config, manager_config) = (key(5), key(6), key(7));
        let access_cert = AccessCert::create(
            "agents.example", AGENT, Holder::new("ag.one").unwrap(), &access.public_key(),
            Duration::hours(24), &self.agent_idp, Some(sref("agents.example", ACCESS_IDX)),
        )
        .unwrap();
        let assertion = Assertion::create(AUD, Duration::minutes(5), &access).unwrap();
        let owner_cert = DeviceCert::create(
            "owner.example", &owner_config.public_key(), Purpose::Authorization,
            Holder::new("br.main").unwrap(), vec![OWNER.into()], Duration::days(90),
            &self.owner_idp, Some(sref("owner.example", OWNER_CERT_IDX)),
        )
        .unwrap();
        let manager_cert = DeviceCert::create(
            b.manager_iss, &manager_config.public_key(), Purpose::Authorization,
            Holder::new("mg.main").unwrap(), vec![MANAGER.into()], Duration::days(90),
            b.manager_idp, Some(sref(b.manager_list_host, MANAGER_CERT_IDX)),
        )
        .unwrap();
        let grant = Warrant::create_v2(
            OWNER, MANAGER, Binding::Holder { matcher: HolderMatcher::new("mg.*").unwrap() }, AUD,
            vec![MANAGE_AGENTS.into(), "sign:sbo:post".into(), capped("contract:deal", "100.00")],
            Duration::days(90), &owner_config, StatusRef { uri: b.registry_uri.clone(), idx: WARRANT_IDX },
        )
        .unwrap();
        let registration = AgentRegistration::create(
            b.registry_host, OWNER, MANAGER, AGENT,
            StatusRef { uri: b.registry_uri.clone(), idx: REGISTRATION_IDX }, b.registry_key,
        )
        .unwrap();
        let record = AgentRecord::create(
            &grant, &registration, HolderMatcher::new("ag.*").unwrap(),
            vec!["sign:sbo:post".into(), capped("contract:deal", "50.00")],
            Duration::hours(24), &manager_config,
        )
        .unwrap();
        [
            access_cert.encoded(), assertion.encoded(), record.encoded(), manager_cert.encoded(),
            registration.encoded(), grant.encoded(), owner_cert.encoded(),
        ]
        .join("~")
    }

    /// A four-object presentation: the agent under a direct warrant from the owner.
    fn four(&self) -> String {
        let (access, owner_config) = (key(5), key(6));
        let access_cert = AccessCert::create(
            "agents.example", AGENT, Holder::new("ag.one").unwrap(), &access.public_key(),
            Duration::hours(24), &self.agent_idp, Some(sref("agents.example", ACCESS_IDX)),
        )
        .unwrap();
        let assertion = Assertion::create(AUD, Duration::minutes(5), &access).unwrap();
        let owner_cert = DeviceCert::create(
            "owner.example", &owner_config.public_key(), Purpose::Authorization,
            Holder::new("br.main").unwrap(), vec![OWNER.into()], Duration::days(90),
            &self.owner_idp, Some(sref("owner.example", OWNER_CERT_IDX)),
        )
        .unwrap();
        let warrant = Warrant::create_v2(
            OWNER, AGENT, Binding::Holder { matcher: HolderMatcher::new("ag.*").unwrap() }, AUD,
            vec!["sign:sbo:post".into()], Duration::days(90), &owner_config, sref(REGISTRY, WARRANT_IDX),
        )
        .unwrap();
        [access_cert.encoded(), assertion.encoded(), warrant.encoded(), owner_cert.encoded()].join("~")
    }

    /// The four foreign lists, with `revoked` = (host, idx) bits set.
    fn lists(&self, revoked: &[(&str, u64)]) -> RwLock<HashMap<String, StatusListToken>> {
        let mut m = HashMap::new();
        for (host, k) in [
            ("owner.example", &self.owner_idp),
            ("manager.example", &self.manager_idp),
            ("agents.example", &self.agent_idp),
            (REGISTRY, &self.registry),
        ] {
            let bits = revoked.iter().filter(|(h, _)| *h == host).map(|(_, i)| *i);
            let uri = list_uri(host);
            let tok = StatusListToken::create(host, &uri, &StatusList::from_revoked(bits, 1024), k).unwrap();
            m.insert(uri, tok);
        }
        RwLock::new(m)
    }
}

fn ctx(cache: &RwLock<HashMap<String, StatusListToken>>) -> StatusCtx<'_> {
    StatusCtx { own_uri: OWN_LIST.into(), is_own_revoked: &|_| Ok(false), cache, allow_private_hosts: false }
}

// ---------------------------------------------------------------------------
// The seven objects verify, through each entry point.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn seven_objects_verify_through_the_hosted_entry_point() {
    let w = World::new();
    let cache = w.lists(&[]);
    let r = verify_access_with_dns(&w.chain(&w.build()), AUD, &w.disc(), &[], ctx(&cache)).await;
    assert_eq!(r.status, "okay", "{:?}", r.reason);
    // The owner is the attributed identity, the agent acts, the manager is named.
    assert_eq!(r.email.as_deref(), Some(OWNER));
    assert_eq!(r.grantee.as_deref(), Some(AGENT));
    assert_eq!(r.actor.as_deref(), Some(AGENT));
    assert_eq!(r.manager.as_deref(), Some(MANAGER));
    assert_eq!(r.issuer.as_deref(), Some("owner.example"));
    assert_eq!(r.grantee_issuer.as_deref(), Some("agents.example"));
    assert_eq!(r.holder.as_deref(), Some("ag.one"));

    let out = serde_json::to_value(&r).unwrap();
    assert_eq!(out["actor"], json!(AGENT));
    assert_eq!(out["manager"], json!(MANAGER));
    // The scopes are the agent record's, verbatim: the narrowed cap, and no marker.
    assert_eq!(
        out["scopes"],
        json!(["sign:sbo:post", { "scope": "contract:deal", "cap": { "amount": "50.00", "currency": "USD" } }])
    );
    // All five refs go back to the RP for its later re-checks.
    assert_eq!(
        out["status_refs"],
        json!([
            { "uri": list_uri("agents.example"), "idx": ACCESS_IDX },
            { "uri": list_uri("owner.example"), "idx": OWNER_CERT_IDX },
            { "uri": list_uri(REGISTRY), "idx": WARRANT_IDX },
            { "uri": list_uri("manager.example"), "idx": MANAGER_CERT_IDX },
            { "uri": list_uri(REGISTRY), "idx": REGISTRATION_IDX },
        ])
    );
}

#[tokio::test]
async fn seven_objects_verify_through_the_core_entry_points() {
    let w = World::new();
    let cache = w.lists(&[]);
    let pres = w.chain(&w.build());

    let c = verify_chain_core(&pres, AUD, &w.disc(), &[], ctx(&cache)).await.unwrap();
    assert_eq!(c.owner(), OWNER);
    assert_eq!(c.actor(), AGENT);
    assert_eq!(c.manager(), Some(MANAGER));
    assert_eq!(c.links[0].manager_issuer, "manager.example");
    assert_eq!(c.links[0].registry, REGISTRY);
    assert_eq!(c.scope_entries(), &["sign:sbo:post".into(), capped("contract:deal", "50.00")]);

    // The four-object shape of the same result: the chain folded in.
    let v = verify_access_core(&pres, AUD, &w.disc(), &[], ctx(&cache)).await.unwrap();
    assert_eq!(v.email, OWNER);
    assert_eq!(v.grantee, AGENT);
    assert_eq!(v.scopes, vec!["sign:sbo:post".to_string(), "contract:deal".to_string()]);
}

/// A registry that is this deployment itself: the warrant's and the
/// registration's bits are on the own list, answered by the local store,
/// and the registration verifies under the deployment's own issuer keys.
#[tokio::test]
async fn own_registry_registration_and_warrant_bits_are_answered_locally() {
    let w = World::new();
    let cache = w.lists(&[]);
    let b = Build { registry_host: "browserid.me", registry_uri: OWN_LIST.into(), registry_key: &w.fallback, ..w.build() };
    let pres = w.chain(&b);

    let clear = StatusCtx { own_uri: OWN_LIST.into(), is_own_revoked: &|_| Ok(false), cache: &cache, allow_private_hosts: false };
    let r = verify_access_with_dns(&pres, AUD, &w.disc(), &[], clear).await;
    assert_eq!(r.status, "okay", "{:?}", r.reason);
    assert_eq!(r.manager.as_deref(), Some(MANAGER));

    for (idx, label) in [(REGISTRATION_IDX, "registration revoked"), (WARRANT_IDX, "warrant revoked")] {
        let revoked = move |i: u64| Ok(i == idx);
        let st = StatusCtx { own_uri: OWN_LIST.into(), is_own_revoked: &revoked, cache: &cache, allow_private_hosts: false };
        let r = verify_access_with_dns(&pres, AUD, &w.disc(), &[], st).await;
        assert_eq!(r.status, "failure");
        assert_eq!(r.reason.as_deref(), Some(label));
    }

    let down = StatusCtx { own_uri: OWN_LIST.into(), is_own_revoked: &|_| Err("db down".into()), cache: &cache, allow_private_hosts: false };
    let r = verify_access_with_dns(&pres, AUD, &w.disc(), &[], down).await;
    assert_eq!(r.status, "failure");
    assert!(r.reason.unwrap().contains("status unavailable (fail-closed)"));
}

// ---------------------------------------------------------------------------
// Status: five refs, each fail-closed.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn each_of_the_five_status_bits_refuses() {
    let w = World::new();
    let pres = w.chain(&w.build());
    for (host, idx, reason) in [
        ("agents.example", ACCESS_IDX, "access cert revoked"),
        ("manager.example", MANAGER_CERT_IDX, "manager config cert revoked"),
        (REGISTRY, REGISTRATION_IDX, "registration revoked"),
        (REGISTRY, WARRANT_IDX, "warrant revoked"),
        ("owner.example", OWNER_CERT_IDX, "config cert revoked"),
    ] {
        let cache = w.lists(&[(host, idx)]);
        let r = verify_access_with_dns(&pres, AUD, &w.disc(), &[], ctx(&cache)).await;
        assert_eq!(r.status, "failure", "bit {idx} on {host} must refuse");
        assert_eq!(r.reason.as_deref(), Some(reason));
        assert!(r.email.is_none() && r.actor.is_none() && r.manager.is_none());

        let e = verify_chain_core(&pres, AUD, &w.disc(), &[], ctx(&cache)).await.unwrap_err();
        assert_eq!(e, reason);
        let e = verify_access_core(&pres, AUD, &w.disc(), &[], ctx(&cache)).await.unwrap_err();
        assert_eq!(e, reason);
    }
    // Sanity: another bit on the registry's list refuses nothing.
    let cache = w.lists(&[(REGISTRY, 500)]);
    let r = verify_access_with_dns(&pres, AUD, &w.disc(), &[], ctx(&cache)).await;
    assert_eq!(r.status, "okay", "{:?}", r.reason);
}

/// A list that cannot be had is a refusal, for the two refs a link adds as
/// for the other three. (The list is not seeded and the SSRF guard is on, so
/// the fetch of the `.example` list fails.) The registry's list is wanted
/// first for the registration's key, so that is where its absence shows.
#[tokio::test]
async fn an_unavailable_list_refuses_for_the_manager_and_the_registration() {
    let w = World::new();
    let pres = w.chain(&w.build());
    for (missing, prefix) in [
        ("manager.example", "manager config cert status unavailable (fail-closed)"),
        (REGISTRY, "registration: the registry at https://registry.example/.well-known/browserid-status did not resolve"),
    ] {
        let cache = w.lists(&[]);
        cache.write().unwrap().remove(&list_uri(missing));
        let r = verify_access_with_dns(&pres, AUD, &w.disc(), &[], ctx(&cache)).await;
        assert_eq!(r.status, "failure");
        let reason = r.reason.unwrap();
        assert!(reason.starts_with(prefix), "{reason}");
    }
}

/// A manager's config cert may not name someone else's list (§6.3): its
/// `status.uri` host is its own issuer, as for the other two certs.
#[tokio::test]
async fn manager_config_cert_pointing_at_another_hosts_list_refuses() {
    let w = World::new();
    let cache = w.lists(&[]);
    // Its own issuer's list would do; the registry's will not, though that
    // list is reachable and the bit on it is clear.
    let b = Build { manager_list_host: REGISTRY, ..w.build() };
    let r = verify_access_with_dns(&w.chain(&b), AUD, &w.disc(), &[], ctx(&cache)).await;
    assert_eq!(r.status, "failure");
    let reason = r.reason.unwrap();
    assert!(reason.starts_with("manager config cert status.uri host is not its issuer 'manager.example'"), "{reason}");

    // A manager whose domain has no primary: the fallback issues its cert,
    // and the cert names the fallback's list (here the verifier's own).
    let mut disc = w.disc();
    disc.primaries.remove("manager.example");
    let b = Build { manager_iss: "browserid.me", manager_idp: &w.fallback, manager_list_host: "browserid.me", ..w.build() };
    let r = verify_access_with_dns(&w.chain(&b), AUD, &disc, &["browserid.me".into()], ctx(&cache)).await;
    assert_eq!(r.status, "okay", "{:?}", r.reason);
    assert_eq!(r.manager.as_deref(), Some(MANAGER));
}

// ---------------------------------------------------------------------------
// The manager's issuer.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn unresolvable_manager_issuer_refuses() {
    let w = World::new();
    let cache = w.lists(&[]);
    let mut disc = w.disc();
    disc.bogus.insert("manager.example".into());
    let r = verify_access_with_dns(&w.chain(&w.build()), AUD, &disc, &[], ctx(&cache)).await;
    assert_eq!(r.status, "failure");
    let reason = r.reason.unwrap();
    assert!(reason.starts_with("manager: discovery failed"), "{reason}");
}

#[tokio::test]
async fn manager_issuer_must_be_authoritative_for_the_manager() {
    let w = World::new();
    let cache = w.lists(&[]);

    // Another primary vouches for the manager: its signature is good under
    // its own key, and it is not the manager's domain's issuer.
    let b = Build { manager_iss: "agents.example", manager_idp: &w.agent_idp, ..w.build() };
    let r = verify_access_with_dns(&w.chain(&b), AUD, &w.disc(), &[], ctx(&cache)).await;
    assert_eq!(r.status, "failure");
    assert!(r.reason.unwrap().contains("not authorized for primary domain 'manager.example'"));

    // The fallback vouches for a manager whose domain has a primary.
    let b = Build { manager_iss: "browserid.me", manager_idp: &w.fallback, ..w.build() };
    let r = verify_access_with_dns(&w.chain(&b), AUD, &w.disc(), &["browserid.me".into()], ctx(&cache)).await;
    assert_eq!(r.status, "failure");
    assert!(r.reason.unwrap().contains("not authorized for primary domain 'manager.example'"));

    // The right issuer name, the wrong key.
    let rogue = key(8);
    let b = Build { manager_idp: &rogue, ..w.build() };
    let r = verify_access_with_dns(&w.chain(&b), AUD, &w.disc(), &[], ctx(&cache)).await;
    assert_eq!(r.status, "failure", "a manager cert not signed by its issuer's key must refuse");
}

// ---------------------------------------------------------------------------
// The registry's keys.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn unresolvable_registry_host_refuses() {
    let w = World::new();
    let cache = w.lists(&[]);
    let pres = w.chain(&w.build());

    // Discovery fails for the registry host.
    let mut disc = w.disc();
    disc.bogus.insert(REGISTRY.into());
    let r = verify_access_with_dns(&pres, AUD, &disc, &[], ctx(&cache)).await;
    assert_eq!(r.status, "failure");
    let reason = r.reason.unwrap();
    assert!(reason.starts_with("registration: the registry at https://registry.example/.well-known/browserid-status did not resolve"), "{reason}");


    // The registry host publishes no key of its own: discovery answers with
    // the fallback's, which is not the registry's — even when the fallback
    // itself signed the registration.
    let mut disc = w.disc();
    disc.primaries.remove(REGISTRY);
    let r = verify_access_with_dns(&pres, AUD, &disc, &[], ctx(&cache)).await;
    assert_eq!(r.status, "failure");
    assert!(r.reason.unwrap().contains("publishes no issuer key of its own"));
    let b = Build { registry_key: &w.fallback, ..w.build() };
    let r = verify_access_with_dns(&w.chain(&b), AUD, &disc, &["browserid.me".into()], ctx(&cache)).await;
    assert_eq!(r.status, "failure");
    assert!(r.reason.unwrap().contains("publishes no issuer key of its own"));
}

#[tokio::test]
async fn registration_not_signed_by_the_registry_refuses() {
    let w = World::new();
    let cache = w.lists(&[]);
    // Signed by the manager's issuer, by the owner's, by a stranger: none
    // is a key of the host the registration's status.uri names.
    for k in [&w.manager_idp, &w.owner_idp, &key(8)] {
        let b = Build { registry_key: k, ..w.build() };
        let r = verify_access_with_dns(&w.chain(&b), AUD, &w.disc(), &[], ctx(&cache)).await;
        assert_eq!(r.status, "failure", "{:?}", r);
    }
}

/// A hosted primary's list lives on its provider, signed with the primary's
/// key (§6.3). A registration whose bit is on that list is signed with that
/// key too, and verifies under it; the provider's own key does not sign for
/// that list.
#[tokio::test]
async fn hosted_primarys_registration_verifies_under_the_key_of_its_list() {
    let w = World::new();
    let provider = key(10);
    let uri = "https://idp.example/status/owner.example".to_string();
    let mut disc = w.disc();
    disc.primaries.insert("idp.example".into(), provider.public_key());
    disc.delegates.insert("owner.example".into(), "idp.example".into());
    let cache = w.lists(&[]);
    let seed = |revoked: Option<u64>| {
        let tok = StatusListToken::create("owner.example", &uri, &StatusList::from_revoked(revoked, 1024), &w.owner_idp).unwrap();
        cache.write().unwrap().insert(uri.clone(), tok);
    };
    seed(None);

    let b = Build { registry_host: "idp.example", registry_uri: uri.clone(), registry_key: &w.owner_idp, ..w.build() };
    let pres = w.chain(&b);
    let r = verify_access_with_dns(&pres, AUD, &disc, &[], ctx(&cache)).await;
    assert_eq!(r.status, "okay", "{:?}", r.reason);
    assert_eq!(r.manager.as_deref(), Some(MANAGER));

    // The provider's own key is not the key of that list.
    let b = Build { registry_host: "idp.example", registry_uri: uri.clone(), registry_key: &provider, ..w.build() };
    let r = verify_access_with_dns(&w.chain(&b), AUD, &disc, &[], ctx(&cache)).await;
    assert_eq!(r.status, "failure", "{:?}", r);

    // The agent's bit on the hosted list refuses.
    seed(Some(REGISTRATION_IDX));
    let r = verify_access_with_dns(&pres, AUD, &disc, &[], ctx(&cache)).await;
    assert_eq!(r.reason.as_deref(), Some("registration revoked"));
}

// ---------------------------------------------------------------------------
// Four objects: as before.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn four_objects_read_as_before() {
    let w = World::new();
    let cache = w.lists(&[]);
    let r = verify_access_with_dns(&w.four(), AUD, &w.disc(), &[], ctx(&cache)).await;
    assert_eq!(r.status, "okay", "{:?}", r.reason);
    assert!(r.actor.is_none() && r.manager.is_none());
    // Exactly the keys, and the three refs in the order, of the response
    // before links existed.
    assert_eq!(
        serde_json::to_value(&r).unwrap(),
        json!({
            "status": "okay",
            "email": OWNER,
            "grantee": AGENT,
            "holder": "ag.one",
            "scopes": ["sign:sbo:post"],
            "issuer": "owner.example",
            "grantee_issuer": "agents.example",
            "status_refs": [
                { "uri": list_uri("agents.example"), "idx": ACCESS_IDX },
                { "uri": list_uri("owner.example"), "idx": OWNER_CERT_IDX },
                { "uri": list_uri(REGISTRY), "idx": WARRANT_IDX },
            ],
        })
    );

    let c = verify_chain_core(&w.four(), AUD, &w.disc(), &[], ctx(&cache)).await.unwrap();
    assert_eq!((c.owner(), c.actor(), c.manager()), (OWNER, AGENT, None));
    assert!(c.links.is_empty());
}

/// With no link the marker changes nothing, and nothing asks for a registry:
/// a manager presenting its own grant verifies though the registry host
/// does not resolve.
#[tokio::test]
async fn a_manager_presenting_its_own_grant_needs_no_registry_key() {
    let w = World::new();
    let cache = w.lists(&[]);
    let (access, owner_config) = (key(5), key(6));
    let access_cert = AccessCert::create(
        "manager.example", MANAGER, Holder::new("mg.main").unwrap(), &access.public_key(),
        Duration::hours(24), &w.manager_idp, Some(sref("manager.example", MANAGER_CERT_IDX)),
    )
    .unwrap();
    let assertion = Assertion::create(AUD, Duration::minutes(5), &access).unwrap();
    let owner_cert = DeviceCert::create(
        "owner.example", &owner_config.public_key(), Purpose::Authorization,
        Holder::new("br.main").unwrap(), vec![OWNER.into()], Duration::days(90),
        &w.owner_idp, Some(sref("owner.example", OWNER_CERT_IDX)),
    )
    .unwrap();
    let grant = Warrant::create_v2(
        OWNER, MANAGER, Binding::Holder { matcher: HolderMatcher::new("mg.*").unwrap() }, AUD,
        vec![MANAGE_AGENTS.into(), "sign:sbo:post".into()],
        Duration::days(90), &owner_config, sref(REGISTRY, WARRANT_IDX),
    )
    .unwrap();
    let pres = [access_cert.encoded(), assertion.encoded(), grant.encoded(), owner_cert.encoded()].join("~");

    let mut disc = w.disc();
    disc.primaries.remove(REGISTRY);
    let r = verify_access_with_dns(&pres, AUD, &disc, &[], ctx(&cache)).await;
    assert_eq!(r.status, "okay", "{:?}", r.reason);
    assert_eq!(r.grantee.as_deref(), Some(MANAGER));
    assert!(r.manager.is_none());
}

/// Refusals at the parse keep their four-object wording for a string too
/// short to hold a link, and say what is out of place in a longer one.
#[tokio::test]
async fn parse_refusals() {
    let w = World::new();
    let cache = w.lists(&[]);
    let four = w.four();
    let parts: Vec<&str> = four.split('~').collect();

    let three = parts[..3].join("~");
    let r = verify_access_with_dns(&three, AUD, &w.disc(), &[], ctx(&cache)).await;
    assert_eq!(
        r.reason.as_deref(),
        Some("parse: Invalid provisioning material: presentation: expected access_cert~assertion~warrant~config_cert")
    );

    // Seven objects in the wrong order.
    let chain = w.chain(&w.build());
    let mut p: Vec<&str> = chain.split('~').collect();
    p.swap(2, 4);
    let r = verify_access_with_dns(&p.join("~"), AUD, &w.disc(), &[], ctx(&cache)).await;
    assert_eq!(r.status, "failure");
    assert_eq!(
        r.reason.as_deref(),
        Some("parse: Invalid provisioning material: presentation: expected a warrant at the root, found an agent registration")
    );

    // A link's three objects with the registration left out.
    let p: Vec<&str> = chain.split('~').enumerate().filter(|(i, _)| *i != 4).map(|(_, s)| s).collect();
    let r = verify_access_with_dns(&p.join("~"), AUD, &w.disc(), &[], ctx(&cache)).await;
    assert_eq!(r.status, "failure");
    assert!(r.reason.unwrap().starts_with("parse: "));
}
