//! Managed agents: a manager passes an owner's grant on to an agent.
//!
//! Two signed objects and the presentation that carries them:
//!
//! - [`AgentRegistration`] (`browserid-agent-registration-v1`), signed by the
//!   owner's registry with the key that signs its status list. It names the
//!   owner, the manager and the agent, and gives the agent a revocation bit.
//! - [`AgentRecord`] (`browserid-agent-record-v1`), signed by the manager's
//!   config key. It has a warrant's shape, names the manager grant it derives
//!   from by hash (`parent`), and may only narrow that grant's scopes.
//! - [`ChainPresentation`], the bundle read by type:
//!
//! ```text
//! presentation = actor  link*  root
//! actor        = access_cert ~ assertion
//! link         = agent_record ~ config_cert ~ registration
//! root         = warrant ~ config_cert
//! ```
//!
//! With no link this is today's four objects, and
//! [`ChainPresentation::verify_at`] hands them to
//! [`AccessPresentation::verify_at`] unchanged. At most [`MAX_CHAIN_LINKS`]
//! links are accepted.
//!
//! A manager grant is an ordinary warrant that carries the bare scope
//! [`MANAGE_AGENTS`]. An agent record never carries it, so an agent cannot
//! pass anything on. A grant that carries an `as:` scope cannot be a parent.
//!
//! Like the rest of this crate, verification here is offline. The caller
//! supplies the keys, and MUST check every status ref the result lists
//! ([`VerifiedChain::status_checks`]), fail-closed.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::device::{
    AccessCert, AccessPresentation, Binding, BindingSet, DeviceCert, HolderMatcher, Purpose,
    ScopeEntry, ScopeParams, VerifiedAccess, Warrant, WarrantClaims, ACCESS_CERT_VALIDITY_HOURS,
    TYP_ACCESS_CERT, TYP_DEVICE_CERT, TYP_WARRANT, TYP_WARRANT_V2,
};
use crate::identity::{email_parts, identity_eq, is_grantee_matcher};
use crate::jws::{invalid, jws_decode, jws_sign, jws_sign_issuer, jws_verify, jws_verify_issuer};
use crate::keys::{IssuerKeys, Signer};
use crate::status::StatusRef;
use crate::time::{check_window, CLOCK_SKEW_SECONDS};
use crate::{Assertion, Error, PublicKey, Result};

pub const TYP_AGENT_REGISTRATION: &str = "browserid-agent-registration-v1";
pub const TYP_AGENT_RECORD: &str = "browserid-agent-record-v1";

/// The marker: a bare scope on a manager grant. Its presence means the
/// grant's other scope entries may be passed on to registered agents,
/// narrowed or equal.
pub const MANAGE_AGENTS: &str = "manage:agents";

/// The scope namespace a manager grant must not carry: an agent's write is
/// authored by the agent, with the owner as its grantor.
pub const AS_SCOPE_PREFIX: &str = "as:";

/// How many links a verifier accepts between the actor and the root.
pub const MAX_CHAIN_LINKS: usize = 1;

/// The reference life of an agent record: the access-cert default.
pub const AGENT_RECORD_VALIDITY_HOURS: i64 = ACCESS_CERT_VALIDITY_HOURS;

/// The most objects a presentation is split into before it is refused
/// unread. Far above any chain this verifier accepts.
const MAX_PRESENTATION_OBJECTS: usize = 32;

const REGISTRATION: &str = "agent registration";
const RECORD: &str = "agent record";
const GRANT: &str = "manager grant";

/// Does a scope list carry the marker [`MANAGE_AGENTS`]?
pub fn carries_manage_agents(scopes: &[ScopeEntry]) -> bool {
    scopes.iter().any(|s| s.scope() == MANAGE_AGENTS)
}

/// Does a scope list carry any `as:` scope?
pub fn carries_as_scope(scopes: &[ScopeEntry]) -> bool {
    scopes.iter().any(|s| s.scope().starts_with(AS_SCOPE_PREFIX))
}

/// May this warrant be the parent of an agent record? It must carry
/// [`MANAGE_AGENTS`] bare, carry no `as:` scope, have an exact grantee, a
/// binding of exactly one `holder` entry, and a status ref. These rules
/// apply only to the root of a link: with no link a warrant verifies as it
/// would without the marker.
pub fn check_passable(grant: &WarrantClaims) -> Result<()> {
    if !carries_manage_agents(&grant.scopes) {
        return Err(invalid(GRANT, format!("does not carry {MANAGE_AGENTS}")));
    }
    if grant.scopes.iter().any(|s| s.scope() == MANAGE_AGENTS && !is_bare(s)) {
        return Err(invalid(GRANT, format!("{MANAGE_AGENTS} must be bare: it takes no parameter")));
    }
    if let Some(s) = grant.scopes.iter().find(|s| s.scope().starts_with(AS_SCOPE_PREFIX)) {
        return Err(invalid(
            GRANT,
            format!("carries '{}': a grant with an as: scope cannot be passed on", s.scope()),
        ));
    }
    if is_grantee_matcher(&grant.grantee) || email_parts(&grant.grantee).is_none() {
        return Err(invalid(GRANT, "a record without an exact grantee cannot be passed on"));
    }
    if !matches!(grant.binding_set().entries(), [Binding::Holder { .. }]) {
        return Err(invalid(GRANT, "only a record bound by exactly one holder entry can be passed on"));
    }
    if grant.status.is_none() {
        return Err(invalid(GRANT, "has no status"));
    }
    Ok(())
}

/// Is this entry the bare form: a string, or an object with no parameter?
fn is_bare(e: &ScopeEntry) -> bool {
    params_of(e) == params_of(&ScopeEntry::Bare(e.scope().to_string()))
}

/// Is `child` no looser than `parent`, parameter by parameter? An equal
/// parameter (JSON equality) passes with no knowledge of its family; an
/// unequal one must be stricter by the family's order, and an order that
/// cannot be evaluated (a malformed amount, another currency or indexer)
/// refuses.
fn no_looser(child: &ScopeParams, parent: &ScopeParams) -> bool {
    let (mut c, mut p) = (child.clone(), parent.clone());
    macro_rules! drop_equal {
        ($($f:ident),*) => {$(
            if p.$f.is_some() && c.$f == p.$f {
                c.$f = None;
                p.$f = None;
            }
        )*};
    }
    drop_equal!(mode, cap, counterparties, max_duration, min_reputation);
    c.is_at_least_as_strict_as(&p)
}

/// The host of an `http(s)` URI: no userinfo, port dropped.
fn uri_host(uri: &str) -> Option<&str> {
    let rest = uri.strip_prefix("https://").or_else(|| uri.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.contains('@') {
        return None;
    }
    let host = match authority.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        Some(_) => return None,
        None => authority,
    };
    (!host.is_empty()).then_some(host)
}

/// The narrowing rule: every entry of `child` appears in `parent` by scope
/// string; a parameter on the parent entry is present on the child and at
/// equal or stricter (equal is JSON equality; otherwise
/// [`ScopeParams::is_at_least_as_strict_as`]'s order, and an order that
/// cannot be evaluated refuses); the child may add parameters the parent
/// lacks. [`MANAGE_AGENTS`] is never passed on.
pub fn check_narrowing(child: &[ScopeEntry], parent: &[ScopeEntry]) -> Result<()> {
    for c in child {
        if c.scope() == MANAGE_AGENTS {
            return Err(invalid(RECORD, format!("must not carry {MANAGE_AGENTS}")));
        }
        let mut in_parent = parent.iter().filter(|p| p.scope() == c.scope()).peekable();
        if in_parent.peek().is_none() {
            return Err(invalid(
                RECORD,
                format!("scope '{}' is not in the manager grant", c.scope()),
            ));
        }
        let c = params_of(c);
        if !in_parent.any(|p| no_looser(&c, &params_of(p))) {
            return Err(invalid(
                RECORD,
                format!("scope '{}' is looser than in the manager grant", c.scope),
            ));
        }
    }
    Ok(())
}

/// An entry as parameters: a bare entry has none.
fn params_of(e: &ScopeEntry) -> ScopeParams {
    match e {
        ScopeEntry::Parameterized(p) => p.clone(),
        ScopeEntry::Bare(s) => ScopeParams {
            scope: s.clone(),
            mode: None,
            cap: None,
            counterparties: None,
            max_duration: None,
            min_reputation: None,
        },
    }
}

/// `sha256:<base64url>` of an object's exact encoded bytes: the key-hash
/// form, applied to a signed object. An agent record names its parent so.
pub fn object_hash(encoded: &str) -> String {
    format!("sha256:{}", URL_SAFE_NO_PAD.encode(Sha256::digest(encoded.as_bytes())))
}

fn is_object_hash(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(|b| {
        b.len() == 43 && URL_SAFE_NO_PAD.decode(b).is_ok_and(|d| d.len() == 32)
    })
}

fn exact_email(s: &str) -> bool {
    !is_grantee_matcher(s) && email_parts(s).is_some()
}

// ===========================================================================
// The registration (signed by the registry).
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRegistrationClaims {
    pub typ: String,
    /// The registry host.
    pub iss: String,
    /// The owner.
    pub grantor: String,
    /// Who passes the grant on: the grantee of the manager grant.
    pub manager: String,
    /// The agent identity, exact.
    pub grantee: String,
    /// This agent's revocation bit, on the list the manager grant's bit is on.
    pub status: StatusRef,
    /// When registered.
    pub iat: i64,
}

/// One per (owner, manager, agent). Valid under any of that owner's grants to
/// that manager, so one bit cuts the agent off at every audience.
#[derive(Debug, Clone)]
pub struct AgentRegistration {
    encoded: String,
    claims: AgentRegistrationClaims,
}

impl AgentRegistration {
    /// Sign a registration with the key that signs the status list at
    /// `status.uri`.
    pub fn create(
        registry_host: &str,
        grantor: &str,
        manager: &str,
        grantee: &str,
        status: StatusRef,
        registry_key: &dyn Signer,
    ) -> Result<Self> {
        let claims = AgentRegistrationClaims {
            typ: TYP_AGENT_REGISTRATION.to_string(),
            iss: registry_host.to_string(),
            grantor: grantor.to_string(),
            manager: manager.to_string(),
            grantee: grantee.to_string(),
            status,
            iat: Utc::now().timestamp(),
        };
        Self::validate_claims(&claims)?;
        Self::from_claims(claims, registry_key)
    }

    /// Sign explicit claims, unchecked (fixtures and vectors).
    pub fn from_claims(claims: AgentRegistrationClaims, registry_key: &dyn Signer) -> Result<Self> {
        Ok(Self { encoded: jws_sign_issuer(&claims, registry_key)?, claims })
    }

    /// Parse (no signature check); rejects a wrong `typ`, an unknown claim
    /// (there is no `exp`), identities that are not exact emails, a grantee
    /// equal to the grantor, and an `iss` that is not the host of `status.uri`.
    pub fn parse(encoded: &str) -> Result<Self> {
        let claims: AgentRegistrationClaims = jws_decode(encoded, REGISTRATION)?;
        Self::validate_claims(&claims)?;
        Ok(Self { encoded: encoded.to_string(), claims })
    }

    fn validate_claims(c: &AgentRegistrationClaims) -> Result<()> {
        if c.typ != TYP_AGENT_REGISTRATION {
            return Err(invalid(REGISTRATION, format!("typ '{}'", c.typ)));
        }
        for (name, v) in [("grantor", &c.grantor), ("manager", &c.manager), ("grantee", &c.grantee)] {
            if !exact_email(v) {
                return Err(invalid(REGISTRATION, format!("{name} must be an exact well-formed email")));
            }
        }
        if identity_eq(&c.grantee, &c.grantor) {
            return Err(invalid(REGISTRATION, "the grantor's own address cannot be a managed agent"));
        }
        if !uri_host(&c.status.uri).is_some_and(|h| crate::identity::domain_eq(h, &c.iss)) {
            return Err(invalid(REGISTRATION, "iss is not the host of status.uri"));
        }
        Ok(())
    }

    /// [`Self::verify`] under whichever of the registry's status-list keys the
    /// registration's `kid` names.
    pub fn verify_issuer(&self, keys: &IssuerKeys, expected_uri: &str) -> Result<()> {
        self.verify(keys.select(&self.encoded)?, expected_uri)
    }

    /// Verify the signature under the key that signs the status list at
    /// `expected_uri`, and that the registration's bit is on that list.
    pub fn verify(&self, registry_key: &PublicKey, expected_uri: &str) -> Result<()> {
        if self.claims.status.uri != expected_uri {
            return Err(invalid(
                REGISTRATION,
                format!("status.uri is '{}', not '{}'", self.claims.status.uri, expected_uri),
            ));
        }
        jws_verify_issuer(&self.encoded, registry_key, REGISTRATION)
    }

    pub fn claims(&self) -> &AgentRegistrationClaims {
        &self.claims
    }
    pub fn encoded(&self) -> &str {
        &self.encoded
    }
}

// ===========================================================================
// The agent record (signed by the manager's config key).
// ===========================================================================

/// A warrant's claims, plus `manager` and `parent`. `binding` and `status`
/// are always present; an unknown claim is refused.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRecordClaims {
    pub typ: String,
    pub iat: i64,
    pub exp: i64,
    /// The owner: whom the agent's acts are attributed to.
    pub grantor: String,
    /// The signer: the grantee of the manager grant.
    pub manager: String,
    /// The agent identity, exact.
    pub grantee: String,
    /// Exactly one `holder` entry.
    pub binding: BindingSet,
    pub audience: String,
    /// At least one entry, each no looser than the manager grant's.
    pub scopes: Vec<ScopeEntry>,
    /// [`object_hash`] of the manager grant.
    pub parent: String,
    /// Equal to the registration's.
    pub status: StatusRef,
}

impl AgentRecordClaims {
    /// These claims as a v2 warrant's, for the checks that read a warrant
    /// (shape rules, cert constraints).
    pub fn as_warrant_claims(&self) -> WarrantClaims {
        WarrantClaims {
            typ: TYP_WARRANT_V2.to_string(),
            iat: self.iat,
            exp: self.exp,
            grantor: self.grantor.clone(),
            grantee: self.grantee.clone(),
            holder: None,
            binding: Some(self.binding.clone()),
            audience: self.audience.clone(),
            scopes: self.scopes.clone(),
            status: Some(self.status.clone()),
            unknown: Default::default(),
        }
    }

    /// The one holder entry's matcher.
    pub fn holder_matcher(&self) -> Option<&HolderMatcher> {
        self.binding.holder_matcher()
    }
}

#[derive(Debug, Clone)]
pub struct AgentRecord {
    encoded: String,
    claims: AgentRecordClaims,
}

impl AgentRecord {
    /// Sign a record under `parent` for the agent `registration` names.
    /// Grantor, manager, audience, `parent` and `status` are taken from the
    /// two objects. Refuses a parent that cannot be passed on, a registration
    /// that does not belong to it, and scopes that do not narrow it.
    pub fn create(
        parent: &Warrant,
        registration: &AgentRegistration,
        holder: HolderMatcher,
        scopes: Vec<ScopeEntry>,
        validity: Duration,
        manager_config_key: &dyn Signer,
    ) -> Result<Self> {
        let pc = parent.claims();
        let rc = registration.claims();
        check_passable(pc)?;
        check_registration(rc, &rc.grantor, &rc.manager, &rc.grantee, pc)?;
        if !identity_eq(&rc.grantor, &pc.grantor) {
            return Err(invalid(REGISTRATION, "grantor is not the manager grant's"));
        }
        if !identity_eq(&rc.manager, &pc.grantee) {
            return Err(invalid(REGISTRATION, "manager is not the manager grant's grantee"));
        }
        if let Some(s) = scopes.iter().find(|s| !crate::scope::validate_scope_string(s.scope())) {
            return Err(invalid(RECORD, format!("scope '{}' is outside the scope grammar", s.scope())));
        }
        check_narrowing(&scopes, &pc.scopes)?;
        let now = Utc::now();
        let claims = AgentRecordClaims {
            typ: TYP_AGENT_RECORD.to_string(),
            iat: now.timestamp(),
            exp: (now + validity).timestamp(),
            grantor: pc.grantor.clone(),
            manager: pc.grantee.clone(),
            grantee: rc.grantee.clone(),
            binding: Binding::Holder { matcher: holder }.into(),
            audience: pc.audience.clone(),
            scopes,
            parent: object_hash(parent.encoded()),
            status: rc.status.clone(),
        };
        Self::validate_claims(&claims)?;
        Self::from_claims(claims, manager_config_key)
    }

    /// Sign explicit claims, unchecked (fixtures and vectors).
    pub fn from_claims(claims: AgentRecordClaims, manager_config_key: &dyn Signer) -> Result<Self> {
        Ok(Self { encoded: jws_sign(&claims, manager_config_key)?, claims })
    }

    pub fn parse(encoded: &str) -> Result<Self> {
        let claims: AgentRecordClaims = jws_decode(encoded, RECORD)?;
        Self::validate_claims(&claims)?;
        Ok(Self { encoded: encoded.to_string(), claims })
    }

    /// A warrant's shape rules, then the record's own.
    pub fn validate_claims(c: &AgentRecordClaims) -> Result<()> {
        if c.typ != TYP_AGENT_RECORD {
            return Err(invalid(RECORD, format!("typ '{}'", c.typ)));
        }
        Warrant::validate_claims(&c.as_warrant_claims()).map_err(|e| match e {
            Error::InvalidProvisioning(m) => Error::InvalidProvisioning(
                m.strip_prefix("warrant: ").map(|rest| format!("{RECORD}: {rest}")).unwrap_or(m),
            ),
            other => other,
        })?;
        if !matches!(c.binding.entries(), [Binding::Holder { .. }]) {
            return Err(invalid(RECORD, "must carry exactly one holder entry"));
        }
        if !exact_email(&c.grantee) {
            return Err(invalid(RECORD, "grantee must be an exact well-formed email"));
        }
        if !exact_email(&c.manager) {
            return Err(invalid(RECORD, "manager must be an exact well-formed email"));
        }
        if identity_eq(&c.grantee, &c.grantor) {
            return Err(invalid(RECORD, "the grantor's own address cannot be a managed agent"));
        }
        if c.scopes.is_empty() {
            return Err(invalid(RECORD, "must carry at least one scope"));
        }
        if carries_manage_agents(&c.scopes) {
            return Err(invalid(RECORD, format!("must not carry {MANAGE_AGENTS}")));
        }
        if !is_object_hash(&c.parent) {
            return Err(invalid(RECORD, "parent must be sha256:<base64url>"));
        }
        Ok(())
    }

    /// Signature only, under the manager's config key.
    pub fn verify(&self, manager_config_pub: &PublicKey) -> Result<()> {
        jws_verify(&self.encoded, manager_config_pub, RECORD)
    }
    pub fn is_expired(&self) -> bool {
        self.is_expired_at(Utc::now().timestamp())
    }
    pub fn is_expired_at(&self, at: i64) -> bool {
        at > self.claims.exp
    }
    pub fn claims(&self) -> &AgentRecordClaims {
        &self.claims
    }
    pub fn encoded(&self) -> &str {
        &self.encoded
    }
}

/// A registration against the (grantor, manager, agent) it is presented for
/// and the manager grant whose status list its bit must be on.
fn check_registration(
    rc: &AgentRegistrationClaims,
    grantor: &str,
    manager: &str,
    agent: &str,
    grant: &WarrantClaims,
) -> Result<()> {
    if !identity_eq(&rc.grantor, grantor) {
        return Err(invalid(REGISTRATION, "grantor is not the agent record's"));
    }
    if !identity_eq(&rc.manager, manager) {
        return Err(invalid(REGISTRATION, "manager is not the agent record's"));
    }
    if !identity_eq(&rc.grantee, agent) {
        return Err(invalid(REGISTRATION, "grantee is not the agent record's"));
    }
    let Some(gs) = &grant.status else {
        return Err(invalid(GRANT, "has no status"));
    };
    if rc.status.uri != gs.uri {
        return Err(invalid(REGISTRATION, "status.uri is not the manager grant's"));
    }
    Ok(())
}

// ===========================================================================
// The presentation, read by type.
// ===========================================================================

/// One link: an agent record, the config cert of the manager that signed it,
/// and the registry's registration of the agent.
#[derive(Debug, Clone)]
pub struct ChainLink {
    pub record: AgentRecord,
    pub config_cert: DeviceCert,
    pub registration: AgentRegistration,
}

/// `actor link* root`. `links` run from the actor outward. With none, this
/// is an [`AccessPresentation`].
#[derive(Debug, Clone)]
pub struct ChainPresentation {
    pub access_cert: AccessCert,
    pub assertion: Assertion,
    pub links: Vec<ChainLink>,
    /// The root: the owner's warrant. With links, the manager grant.
    pub warrant: Warrant,
    /// The owner's config cert, which signed the root.
    pub config_cert: DeviceCert,
}

impl From<AccessPresentation> for ChainPresentation {
    fn from(p: AccessPresentation) -> Self {
        Self {
            access_cert: p.access_cert,
            assertion: p.assertion,
            links: Vec::new(),
            warrant: p.warrant,
            config_cert: p.config_cert,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    AccessCert,
    Assertion,
    AgentRecord,
    DeviceCert,
    Registration,
    Warrant,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::AccessCert => "an access cert",
            Kind::Assertion => "an assertion",
            Kind::AgentRecord => "an agent record",
            Kind::DeviceCert => "a config cert",
            Kind::Registration => "an agent registration",
            Kind::Warrant => "a warrant",
        }
    }
}

/// An object's kind, from the `typ` claim it declares. The assertion is the
/// one object with no `typ`.
fn kind_of(encoded: &str) -> Result<Kind> {
    let claims: serde_json::Value = jws_decode(encoded, "presentation")?;
    let Some(obj) = claims.as_object() else {
        return Err(invalid("presentation", "an object's claims are not a JSON object"));
    };
    match obj.get("typ") {
        None => Ok(Kind::Assertion),
        Some(serde_json::Value::String(t)) => match t.as_str() {
            TYP_ACCESS_CERT => Ok(Kind::AccessCert),
            TYP_AGENT_RECORD => Ok(Kind::AgentRecord),
            TYP_DEVICE_CERT => Ok(Kind::DeviceCert),
            TYP_AGENT_REGISTRATION => Ok(Kind::Registration),
            TYP_WARRANT | TYP_WARRANT_V2 => Ok(Kind::Warrant),
            other => Err(invalid("presentation", format!("unknown object type '{other}'"))),
        },
        Some(_) => Err(invalid("presentation", "typ is not a string")),
    }
}

fn expect_kind<'a>(parts: &[&'a str], kinds: &[Kind], i: usize, want: Kind, place: &str) -> Result<&'a str> {
    match kinds.get(i) {
        Some(k) if *k == want => Ok(parts[i]),
        Some(k) => Err(invalid(
            "presentation",
            format!("expected {} {place}, found {}", want.name(), k.name()),
        )),
        None => Err(invalid(
            "presentation",
            format!("expected {} {place}, found the end", want.name()),
        )),
    }
}

impl ChainPresentation {
    pub fn encode(&self) -> String {
        let mut parts = vec![self.access_cert.encoded(), self.assertion.encoded()];
        for l in &self.links {
            parts.extend([l.record.encoded(), l.config_cert.encoded(), l.registration.encoded()]);
        }
        parts.extend([self.warrant.encoded(), self.config_cert.encoded()]);
        parts.join("~")
    }

    /// Read a presentation by each object's declared type, in order. Any
    /// other sequence, an unknown type, or more than [`MAX_CHAIN_LINKS`]
    /// links is refused.
    pub fn parse(s: &str) -> Result<Self> {
        let parts: Vec<&str> = s.split('~').collect();
        if parts.len() > MAX_PRESENTATION_OBJECTS {
            return Err(invalid("presentation", "too many objects"));
        }
        let kinds = parts.iter().map(|p| kind_of(p)).collect::<Result<Vec<Kind>>>()?;
        let expect = |i, want, place| expect_kind(&parts, &kinds, i, want, place);

        let access_cert = expect(0, Kind::AccessCert, "first")?;
        let assertion = expect(1, Kind::Assertion, "after the access cert")?;
        let mut i = 2;
        let mut links: Vec<[&str; 3]> = Vec::new();
        while kinds.get(i) == Some(&Kind::AgentRecord) {
            if links.len() == MAX_CHAIN_LINKS {
                return Err(invalid(
                    "presentation",
                    format!("more than {MAX_CHAIN_LINKS} link(s) between the actor and the root"),
                ));
            }
            links.push([
                parts[i],
                expect(i + 1, Kind::DeviceCert, "after the agent record")?,
                expect(i + 2, Kind::Registration, "after the link's config cert")?,
            ]);
            i += 3;
        }
        let warrant = expect(i, Kind::Warrant, "at the root")?;
        let config_cert = expect(i + 1, Kind::DeviceCert, "after the warrant")?;
        if let Some(k) = kinds.get(i + 2) {
            return Err(invalid(
                "presentation",
                format!("expected the end after the root's config cert, found {}", k.name()),
            ));
        }

        Ok(Self {
            access_cert: AccessCert::parse(access_cert)?,
            assertion: Assertion::parse(assertion)?,
            links: links
                .into_iter()
                .map(|[record, cert, registration]| {
                    Ok(ChainLink {
                        record: AgentRecord::parse(record)?,
                        config_cert: DeviceCert::parse(cert)?,
                        registration: AgentRegistration::parse(registration)?,
                    })
                })
                .collect::<Result<Vec<_>>>()?,
            warrant: Warrant::parse(warrant)?,
            config_cert: DeviceCert::parse(config_cert)?,
        })
    }

    /// The four objects, when there is no link.
    pub fn as_access_presentation(&self) -> Option<AccessPresentation> {
        self.links.is_empty().then(|| AccessPresentation {
            access_cert: self.access_cert.clone(),
            assertion: self.assertion.clone(),
            warrant: self.warrant.clone(),
            config_cert: self.config_cert.clone(),
        })
    }

    /// [`Self::check_own_at`] at wall-clock now.
    pub fn check_own(&self, expected_audience: &str) -> Result<()> {
        self.check_own_at(expected_audience, Utc::now().timestamp())
    }

    /// What [`Self::verify_at`] checks that needs no issuer's key: every
    /// signature made with a key the presentation itself carries (the
    /// assertion, the warrant, an agent record), the audience and every time
    /// bound. A caller that looks issuers up runs this first, so that what
    /// cannot verify causes no lookup. Passing it proves nothing about who
    /// presents: [`Self::verify_at`] still has to be called.
    pub fn check_own_at(&self, expected_audience: &str, at: i64) -> Result<()> {
        let (ac, cc, wc) = (self.access_cert.claims(), self.config_cert.claims(), self.warrant.claims());
        check_window("access cert", ac.iat, ac.exp, at, CLOCK_SKEW_SECONDS)?;
        check_window("config cert", cc.iat, cc.exp, at, CLOCK_SKEW_SECONDS)?;
        self.assertion.check_window_at(at)?;
        if self.assertion.audience() != expected_audience {
            return Err(invalid("assertion", "audience mismatch"));
        }
        let grant = if self.links.is_empty() { "warrant" } else { GRANT };
        check_window(grant, wc.iat, wc.exp, at, CLOCK_SKEW_SECONDS)?;
        for link in &self.links {
            let (rc, mcc) = (link.record.claims(), link.config_cert.claims());
            check_window("manager config cert", mcc.iat, mcc.exp, at, CLOCK_SKEW_SECONDS)?;
            check_window(RECORD, rc.iat, rc.exp, at, CLOCK_SKEW_SECONDS)?;
        }
        self.assertion.verify(&ac.access_key)?;
        self.warrant.verify(&cc.public_key)?;
        for link in &self.links {
            link.record.verify(&link.config_cert.claims().public_key)?;
        }
        Ok(())
    }

    /// [`Self::verify_at`] at wall-clock now.
    pub fn verify<F, K, G, R>(
        &self,
        expected_audience: &str,
        get_idp_key: F,
        get_registry_key: G,
    ) -> Result<VerifiedChain>
    where
        F: Fn(&str) -> Result<K>,
        K: Into<IssuerKeys>,
        G: Fn(&str, &str) -> Result<R>,
        R: Into<IssuerKeys>,
    {
        self.verify_at(expected_audience, Utc::now().timestamp(), get_idp_key, get_registry_key)
    }

    /// Verify the signatures and joins for `expected_audience` at the
    /// instant `at`.
    ///
    /// `get_idp_key(issuer_domain)` resolves an issuer's keys, as for
    /// [`AccessPresentation::verify_at`]. It is asked for the actor's
    /// issuer, the manager's and the owner's, and the caller MUST have
    /// checked that each is authoritative for its own identity.
    ///
    /// `get_registry_key(registry_host, status_uri)` resolves the keys that
    /// sign the status list at `status_uri`, the manager grant's list. It is
    /// asked only when a link is present. `registry_host` is the
    /// registration's `iss`, already checked to be the host of `status_uri`:
    /// the caller returns that host's issuer keys, resolved as for its list.
    ///
    /// With no link the result is [`AccessPresentation::verify_at`]'s.
    pub fn verify_at<F, K, G, R>(
        &self,
        expected_audience: &str,
        at: i64,
        get_idp_key: F,
        get_registry_key: G,
    ) -> Result<VerifiedChain>
    where
        F: Fn(&str) -> Result<K>,
        K: Into<IssuerKeys>,
        G: Fn(&str, &str) -> Result<R>,
        R: Into<IssuerKeys>,
    {
        let link = match self.links.as_slice() {
            [] => {
                let p = self.as_access_presentation().expect("no links");
                return Ok(VerifiedChain {
                    access: p.verify_at(expected_audience, at, get_idp_key)?,
                    links: Vec::new(),
                });
            }
            [link] => link,
            _ => {
                return Err(invalid(
                    "presentation",
                    format!("more than {MAX_CHAIN_LINKS} link(s) between the actor and the root"),
                ))
            }
        };

        let ac = self.access_cert.claims();
        let occ = self.config_cert.claims();
        let gc = self.warrant.claims();
        let rc = link.record.claims();
        let mcc = link.config_cert.claims();
        let reg = link.registration.claims();

        // Shape, before any crypto. The struct's fields are public, so the
        // record is checked again here as it was at parse.
        AgentRecord::validate_claims(rc)?;
        AgentRegistration::validate_claims(reg)?;
        check_passable(gc)?;
        let gset = gc.binding_set();

        // The actor: the access cert under its issuer, the assertion under
        // the access key, for this audience.
        let keys = |iss: &str| -> Result<IssuerKeys> { Ok(get_idp_key(iss)?.into()) };
        self.access_cert.verify_issuer(&keys(&ac.iss)?)?;
        check_window("access cert", ac.iat, ac.exp, at, CLOCK_SKEW_SECONDS)?;
        self.assertion.verify(&ac.access_key)?;
        self.assertion.check_window_at(at)?;
        if self.assertion.audience() != expected_audience {
            return Err(invalid("assertion", "audience mismatch"));
        }
        // A record carries a holder entry only, so no stamp is ever due.
        if self.assertion.claims().req_origin.is_some() {
            return Err(invalid("assertion", "req_origin stamped but neither record has a requester entry"));
        }

        // The root (delta step 3): the owner's config cert under its issuer,
        // authoritative for the grantor; the grant under that cert.
        self.config_cert.verify_issuer(&keys(&occ.iss)?)?;
        check_window("config cert", occ.iat, occ.exp, at, CLOCK_SKEW_SECONDS)?;
        if occ.purpose != Purpose::Authorization {
            return Err(invalid("config cert", "not an authorization cert"));
        }
        if !self.config_cert.authorizes_grantor(&gc.grantor) {
            return Err(invalid("config cert", "not authorized for the warrant grantor"));
        }
        self.warrant.verify(&occ.public_key)?;
        check_window(GRANT, gc.iat, gc.exp, at, CLOCK_SKEW_SECONDS)?;

        // The manager's config cert under its issuer, authoritative for the
        // manager. The root joins to it: grantee and holder.
        link.config_cert.verify_issuer(&keys(&mcc.iss)?)?;
        check_window("manager config cert", mcc.iat, mcc.exp, at, CLOCK_SKEW_SECONDS)?;
        if mcc.purpose != Purpose::Authorization {
            return Err(invalid("manager config cert", "not an authorization cert"));
        }
        if !link.config_cert.authorizes_grantor(&rc.manager) {
            return Err(invalid("manager config cert", "not authorized for the record's manager"));
        }
        if !identity_eq(&gc.grantee, &rc.manager) {
            return Err(invalid(RECORD, "manager is not the manager grant's grantee"));
        }
        for entry in gset.entries() {
            if let Binding::Holder { matcher } = entry {
                if !matcher.matches(&mcc.holder) {
                    return Err(invalid(GRANT, "holder matcher does not cover the manager's holder"));
                }
            }
        }

        // The link's record (delta step 4), under the manager's config key.
        link.record.verify(&mcc.public_key)?;
        check_window(RECORD, rc.iat, rc.exp, at, CLOCK_SKEW_SECONDS)?;
        if rc.parent != object_hash(self.warrant.encoded()) {
            return Err(invalid(RECORD, "parent is not the hash of the presented manager grant"));
        }
        if !identity_eq(&rc.grantor, &gc.grantor) {
            return Err(invalid(RECORD, "grantor is not the manager grant's"));
        }
        if rc.audience != gc.audience {
            return Err(invalid(RECORD, "audience is not the manager grant's"));
        }
        check_narrowing(&rc.scopes, &gc.scopes)?;

        // The registration (delta step 5), under the key that signs the
        // manager grant's status list.
        check_registration(reg, &rc.grantor, &rc.manager, &rc.grantee, gc)?;
        let registry_keys: IssuerKeys = get_registry_key(&reg.iss, &reg.status.uri)?.into();
        link.registration.verify_issuer(&registry_keys, &reg.status.uri)?;
        let Some(latest_iat) = at.checked_add(CLOCK_SKEW_SECONDS) else {
            return Err(invalid(REGISTRATION, "verification instant out of range"));
        };
        if reg.iat > latest_iat {
            return Err(invalid(REGISTRATION, "issued in the future (iat > now + skew)"));
        }
        if rc.status != reg.status {
            return Err(invalid(RECORD, "status is not the registration's"));
        }

        // The actor joins the record (delta step 6).
        if !identity_eq(&rc.grantee, &ac.identity) {
            return Err(invalid(RECORD, "grantee != access identity"));
        }
        for entry in rc.binding.entries() {
            if let Binding::Holder { matcher } = entry {
                if !matcher.matches(&ac.holder) {
                    return Err(invalid(RECORD, "holder does not match the record's matcher"));
                }
            }
        }
        if rc.audience != expected_audience {
            return Err(invalid(RECORD, "audience mismatch"));
        }

        // Constraints (§4.7): each presented cert binds the record it
        // stands behind. The agent's access cert and the manager's config
        // cert bind the agent record; the owner's config cert binds the grant.
        let as_warrant = rc.as_warrant_claims();
        if let Some(c) = &ac.constraints {
            c.check("access cert", expected_audience, &as_warrant)?;
        }
        if let Some(c) = &mcc.constraints {
            c.check("manager config cert", expected_audience, &as_warrant)?;
        }
        if let Some(c) = &occ.constraints {
            c.check("config cert", expected_audience, gc)?;
        }

        Ok(VerifiedChain {
            access: VerifiedAccess {
                email: gc.grantor.clone(),
                grantee: ac.identity.clone(),
                issuer: occ.iss.clone(),
                grantee_issuer: ac.iss.clone(),
                holder: ac.holder.clone(),
                scopes: rc.scopes.iter().map(|e| e.scope().to_string()).collect(),
                scope_entries: rc.scopes.clone(),
                req_origin: None,
                access_status: ac.status.clone(),
                config_status: occ.status.clone(),
                warrant_status: gc.status.clone(),
            },
            links: vec![VerifiedLink {
                manager: rc.manager.clone(),
                manager_issuer: mcc.iss.clone(),
                agent: rc.grantee.clone(),
                registry: reg.iss.clone(),
                config_status: mcc.status.clone(),
                registration_status: reg.status.clone(),
            }],
        })
    }
}

// ===========================================================================
// The result.
// ===========================================================================

/// One verified link.
#[derive(Debug, Clone)]
pub struct VerifiedLink {
    /// Who passed the grant on.
    pub manager: String,
    /// The issuer of the manager's config cert.
    pub manager_issuer: String,
    /// Whom it was passed to.
    pub agent: String,
    /// The registration's `iss`: the registry host.
    pub registry: String,
    /// The manager's config cert's revocation ref.
    pub config_status: Option<StatusRef>,
    /// The agent's revocation bit, on the manager grant's list.
    pub registration_status: StatusRef,
}

/// Which object a status ref belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusSubject {
    /// The actor's access cert (the actor's issuer's list).
    AccessCert,
    /// A manager's config cert (the manager's issuer's list).
    ManagerConfigCert,
    /// An agent's registration (the registry's list).
    Registration,
    /// The root warrant (the registry's list).
    Warrant,
    /// The owner's config cert (the owner's issuer's list).
    ConfigCert,
}

/// One revocation check the caller owes. `status` is `None` when the object
/// carries no ref; what that means is the caller's rule, as it is for
/// [`VerifiedAccess`]'s three.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusCheck {
    pub subject: StatusSubject,
    pub status: Option<StatusRef>,
}

/// A verified presentation.
///
/// `access` reads as it does for four objects, with the chain folded in:
/// `email` is the owner (the root's grantor, the attributed identity),
/// `grantee` is the actor (the agent), `issuer` the owner's issuer,
/// `grantee_issuer` the actor's, and `scopes` / `scope_entries` are the
/// innermost record's, verbatim. `access_status`, `config_status` and
/// `warrant_status` are the actor's access cert, the owner's config cert and
/// the root. With links those three are NOT all there is to check: use
/// [`Self::status_checks`].
#[derive(Debug, Clone)]
pub struct VerifiedChain {
    pub access: VerifiedAccess,
    /// From the actor outward. Empty for four objects.
    pub links: Vec<VerifiedLink>,
}

impl VerifiedChain {
    /// The attributed identity: the root's grantor.
    pub fn owner(&self) -> &str {
        &self.access.email
    }
    /// The acting identity: the access cert's.
    pub fn actor(&self) -> &str {
        &self.access.grantee
    }
    /// The manager the actor acts under, if any.
    pub fn manager(&self) -> Option<&str> {
        self.links.first().map(|l| l.manager.as_str())
    }
    /// The innermost record's scope entries, verbatim.
    pub fn scope_entries(&self) -> &[ScopeEntry] {
        &self.access.scope_entries
    }
    /// Every status ref the caller must check, fail-closed: the access cert,
    /// each manager's config cert, each registration's bit, the root's bit,
    /// the owner's config cert.
    pub fn status_checks(&self) -> Vec<StatusCheck> {
        let mut v = vec![StatusCheck {
            subject: StatusSubject::AccessCert,
            status: self.access.access_status.clone(),
        }];
        for l in &self.links {
            v.push(StatusCheck {
                subject: StatusSubject::ManagerConfigCert,
                status: l.config_status.clone(),
            });
            v.push(StatusCheck {
                subject: StatusSubject::Registration,
                status: Some(l.registration_status.clone()),
            });
        }
        v.push(StatusCheck {
            subject: StatusSubject::Warrant,
            status: self.access.warrant_status.clone(),
        });
        v.push(StatusCheck {
            subject: StatusSubject::ConfigCert,
            status: self.access.config_status.clone(),
        });
        v
    }
}
