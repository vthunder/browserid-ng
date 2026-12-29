// The manager side of managed agents (protocol §5, §7.7; registry-api-v1
// §5.7), mirroring the Rust `browserid_agent::manager` module.
//
// An owner grants a MANAGER a warrant carrying `manage:agents`. The manager
// then connects agents with no further approval at the owner's wallet:
//
//   1. register()   -> POST {registry}/api/v1/agents/register, signed with
//        the manager's AUTHENTICATION cert key. The owner's registry returns
//        a signed registration, which carries the agent's revocation bit.
//   2. signRecord() -> an agent record for one audience, signed with the
//        manager's CONFIG key, naming the manager grant it derives from and
//        narrowing that grant's scopes. Short-lived: reissue it.
//   3. bundleFor()  -> the five objects the agent holds for that audience,
//        for `DeviceAgent.addManagedGrant`.
//
// Neither key leaves the process; only signed objects cross the wire.
import { KeyPair, PublicKey, decodeJwtClaims, objectHash, verifyJws } from "./crypto.mjs";
import { requestProof } from "./device.mjs";
import {
  nowS, identityEq, holderCovers, soleHolderMatcher,
  TYP_DEVICE_CERT, TYP_WARRANT, TYP_AGENT_RECORD, TYP_AGENT_REGISTRATION, AGENT_RECORD_VALIDITY_S,
} from "./protocol.mjs";
import { scopeName, narrowingError, MANAGE_AGENTS } from "./scopes.mjs";
import { AgentError, RequestError } from "./errors.mjs";

const REGISTER_PATH = "/api/v1/agents/register";
const RETIRE_PATH = "/api/v1/agents/retire";
const AS_SCOPE_PREFIX = "as:";

const asKey = (k, what) => {
  try {
    return k instanceof KeyPair ? k : KeyPair.fromStored(k);
  } catch (e) {
    throw new AgentError(`${what}: ${e.message}`);
  }
};

function claimsOf(jws, typ, what) {
  let c;
  try { c = decodeJwtClaims(jws); } catch { /* fall through */ }
  if (!c || typeof c !== "object" || c.typ !== typ) {
    throw new AgentError(`${what}: not a ${typ}`);
  }
  return c;
}

/** A device cert of `purpose` that certifies `key` and names `identity`
 *  exactly (or, with none given, its first identity). Returns the identity. */
function checkCert(cert, key, purpose, what, identity) {
  const c = claimsOf(cert, TYP_DEVICE_CERT, what);
  if (c.purpose !== purpose) throw new AgentError(`${what}: must be an ${purpose} cert`);
  if (c["public-key"] !== key.publicKey) throw new AgentError(`${what}: does not certify the held key`);
  const id = identity ?? c.identities?.[0];
  if (!id) throw new AgentError(`${what}: names no identity`);
  if (!(c.identities ?? []).some((i) => i === id)) throw new AgentError(`${what}: does not name '${id}'`);
  return id;
}

/** The registry's public origin: lowercase scheme and host, default port
 *  dropped (registry-api-v1 §4.4: what a proof's `htu` builds on). */
function originOf(registryBaseUrl) {
  let u;
  try { u = new URL(registryBaseUrl); } catch { throw new AgentError(`registry '${registryBaseUrl}' is not a URL`); }
  return u.origin;
}

/**
 * A manager: holds its own device credential and the manager grants owners
 * gave it, registers agents at the owners' registries, and signs their agent
 * records.
 */
export class AgentManager {
  #authKey;
  #configKey;
  // `${grantor}\n${audience}` -> { warrant, ownerConfigCert, claims }. A
  // manager usually serves many owners at one audience, so the owner is part
  // of the key; the newest grant for a pair replaces the older.
  #grants = new Map();

  /**
   * `authCert` + `authKey`: the manager's authentication cert and its key
   * (signs the registry calls). `configCert` + `configKey`: its config
   * (authorization) cert and key (signs agent records). Keys are `KeyPair`s
   * or the stored form `mldsa44:<base64url seed>`. `grants`: held manager
   * grants, each `warrant~owner_config_cert` (the string an ordinary
   * delegated grant arrives as), or add them later with `addGrant`.
   * `identity`: the manager identity, when the certs name several; both
   * certs must name it exactly. Default: the auth cert's first identity.
   */
  constructor({ authCert, authKey, configCert, configKey, grants = [], identity, http = fetch }) {
    this.#authKey = asKey(authKey, "authKey");
    this.#configKey = asKey(configKey, "configKey");
    this.identity = checkCert(authCert, this.#authKey, "authentication", "authCert", identity);
    checkCert(configCert, this.#configKey, "authorization", "configCert", this.identity);
    this.authCert = authCert;
    this.configCert = configCert;
    this.holder = decodeJwtClaims(configCert).holder;
    this.http = http;
    for (const g of grants) this.addGrant(typeof g === "string" ? g : g.grant);
  }

  toJSON() {
    return { identity: this.identity, grants: this.grants() };
  }
  [Symbol.for("nodejs.util.inspect.custom")]() {
    return `AgentManager { identity: '${this.identity}', grants: ${this.#grants.size} }`;
  }

  /**
   * Hold a manager grant: `warrant~owner_config_cert`, or the two parts.
   * Returns `{ grantor, audience }`. Refuses a warrant that cannot be passed
   * on (protocol §5): it must name this manager exactly as grantee, be bound
   * by exactly one holder entry that covers this manager's holder, carry a
   * status ref and `manage:agents` (bare), carry no `as:` scope, and be
   * signed by the given owner config cert's key.
   */
  addGrant(warrantOrPair, ownerConfigCert) {
    let warrant = warrantOrPair;
    if (ownerConfigCert === undefined) [warrant, ownerConfigCert] = String(warrantOrPair).split("~");
    const bad = (m) => new AgentError(`manager grant: ${m}`);
    const c = claimsOf(warrant, TYP_WARRANT, "manager grant");
    const occ = claimsOf(ownerConfigCert ?? "", TYP_DEVICE_CERT, "manager grant: owner config cert");
    if (!identityEq(c.grantee, this.identity)) throw bad(`grantee is '${c.grantee}', this manager is '${this.identity}'`);
    // identityEq is false for anything but a well-formed exact email.
    if (!identityEq(c.grantor, c.grantor)) throw bad("grantor is not an exact identity");
    const matcher = soleHolderMatcher(c.binding);
    if (!matcher) throw bad("only a record bound by exactly one holder entry can be passed on");
    if (!holderCovers(matcher, this.holder)) throw bad("its holder does not cover this manager's holder");
    if (typeof c.audience !== "string" || !c.audience) throw bad("has no audience");
    if (!c.status || typeof c.status.uri !== "string") throw bad("has no status");
    const scopes = Array.isArray(c.scopes) ? c.scopes : [];
    const marker = scopes.filter((s) => scopeName(s) === MANAGE_AGENTS);
    if (!marker.length) throw bad(`does not carry ${MANAGE_AGENTS}`);
    if (marker.some((s) => typeof s !== "string" && Object.keys(s).some((k) => k !== "scope"))) {
      throw bad(`${MANAGE_AGENTS} must be bare: it takes no parameter`);
    }
    const as = scopes.find((s) => String(scopeName(s)).startsWith(AS_SCOPE_PREFIX));
    if (as) throw bad(`carries '${scopeName(as)}': a grant with an as: scope cannot be passed on`);
    let signed = false;
    try { signed = verifyJws(warrant, PublicKey.parse(occ["public-key"])); } catch { /* not signed */ }
    if (!signed) throw bad("not signed by the owner config cert's key");
    this.#grants.set(`${c.grantor}\n${c.audience}`, { warrant, ownerConfigCert, claims: c });
    return { grantor: c.grantor, audience: c.audience };
  }

  /** Held manager grants: `[{ grantor, audience, grant }]`, `grant` the
   *  `warrant~owner_config_cert` string `addGrant` takes. */
  grants() {
    return [...this.#grants.values()].map((g) => ({
      grantor: g.claims.grantor,
      audience: g.claims.audience,
      grant: `${g.warrant}~${g.ownerConfigCert}`,
    }));
  }

  /** The grant for `audience` from `grantor`; with no grantor, the only
   *  grant held for that audience. */
  #grant(audience, grantor) {
    const held = [...this.#grants.values()].filter(
      (g) => g.claims.audience === audience && (grantor == null || identityEq(g.claims.grantor, grantor)),
    );
    if (!held.length) {
      throw new AgentError(`no manager grant held for ${audience}${grantor ? ` from ${grantor}` : ""}`);
    }
    if (held.length > 1) {
      throw new AgentError(`several owners' manager grants are held for ${audience}: name the grantor`);
    }
    return held[0];
  }

  async #post(what, registryBaseUrl, path, payload) {
    const url = `${originOf(registryBaseUrl)}${path}`;
    const body = JSON.stringify({ device_cert: this.authCert, ...payload });
    // registry-api-v1 §5.7: no session. The `Proof` header (§4.4, with `bh`
    // over these exact body bytes) is signed by the key of the auth cert the
    // body carries.
    const proof = requestProof(this.#authKey, "POST", url, Buffer.from(body, "utf8"));
    const res = await this.http(url, {
      method: "POST",
      headers: { "content-type": "application/json", proof },
      body,
    });
    const json = res.status === 204 ? {} : await res.json().catch(() => ({}));
    if (!res.ok) {
      const reason = [json.error, json.reason, json.error_description].filter(Boolean).join(": ");
      throw new RequestError(what, res.status, reason || "no reason given");
    }
    return json;
  }

  /**
   * Register `agentIdentity` under the manager grant held for `audience`, at
   * the owner's registry (`registryBaseUrl`: the host of the grant's
   * `status.uri`). Returns the registration (a compact JWS). A registration
   * is per (owner, manager, agent), not per audience: one serves every grant
   * from that owner whose status list is the same, and registering again
   * returns the same one.
   *
   * `grantor` names the owner when grants from several owners are held for
   * the audience.
   */
  async register(registryBaseUrl, audience, agentIdentity, { grantor, renew } = {}) {
    const grant = this.#grant(audience, grantor);
    const json = await this.#post("agent register", registryBaseUrl, REGISTER_PATH, {
      warrant: grant.warrant,
      agent: agentIdentity,
      // Only when the owner connects an agent whose registration was revoked
      // or retired: otherwise that is refused (409 agent_revoked).
      ...(renew ? { renew: true } : {}),
    });
    if (typeof json.registration !== "string") throw new AgentError("register response carries no registration");
    this.#checkRegistration(json.registration, grant, agentIdentity);
    return json.registration;
  }

  /** Retire a registration this manager made. Final: the agent is cut off
   *  under this manager at every audience, and cannot be registered again. */
  async retire(registryBaseUrl, { grantor, agent }) {
    await this.#post("agent retire", registryBaseUrl, RETIRE_PATH, { grantor, manager: this.identity, agent });
  }

  /** A registration against the grant it is used under and the agent it is
   *  for. Returns its claims. (Its signature is the verifier's to check.) */
  #checkRegistration(registration, grant, agentIdentity) {
    const r = claimsOf(registration, TYP_AGENT_REGISTRATION, "registration");
    const bad = (m) => new AgentError(`registration: ${m}`);
    if (!identityEq(r.grantor, grant.claims.grantor)) throw bad("grantor is not the manager grant's");
    if (!identityEq(r.manager, grant.claims.grantee)) throw bad("manager is not the manager grant's grantee");
    if (!identityEq(r.grantee, agentIdentity)) throw bad(`is for '${r.grantee}', not '${agentIdentity}'`);
    if (identityEq(r.grantee, r.grantor)) throw bad("the grantor's own address cannot be a managed agent");
    if (!r.status || r.status.uri !== grant.claims.status.uri || !Number.isInteger(r.status.idx)) {
      throw bad("status.uri is not the manager grant's");
    }
    return r;
  }

  /**
   * Sign the agent record for `agentIdentity` at `audience`, with the
   * manager's config key. Returns the record (a compact JWS).
   *
   * `holder` is the agent's holder (or a matcher covering it): the record's
   * one binding entry. `scopes` are the entries passed on, checked here
   * against the manager grant's by the narrowing rule (protocol §5): each
   * scope string appears in the grant, `manage:agents` is never passed on,
   * and a parameter the grant carries is carried unchanged. NOTE: the
   * protocol also allows a STRICTER parameter value; this SDK requires
   * equality (see `narrowingError`). An entry may add parameters the grant
   * lacks. `validitySecs` defaults to 24 hours, the reference life: reissue
   * before it runs out.
   *
   * The owner is the registration's grantor; owner, manager, audience,
   * `parent` and `status` are taken from the grant and the registration.
   */
  signRecord({ audience, agentIdentity, holder, scopes, registration, validitySecs = AGENT_RECORD_VALIDITY_S }) {
    const reg = claimsOf(registration, TYP_AGENT_REGISTRATION, "registration");
    const grant = this.#grant(audience, reg.grantor);
    this.#checkRegistration(registration, grant, agentIdentity);
    if (typeof holder !== "string" || !holder) throw new AgentError("agent record: holder is required");
    if (!Array.isArray(scopes) || !scopes.length) throw new AgentError("agent record: must carry at least one scope");
    const why = narrowingError(scopes, grant.claims.scopes ?? []);
    if (why) throw new AgentError(`agent record: ${why}`);
    if (!Number.isInteger(validitySecs) || validitySecs <= 0) throw new AgentError("agent record: validitySecs must be a positive integer");
    const iat = nowS();
    // The claims, and only these, in browserid-core's AgentRecordClaims
    // order: core refuses an unknown claim.
    return this.#configKey.jws({ typ: "JWT" }, {
      typ: TYP_AGENT_RECORD,
      iat,
      exp: iat + validitySecs,
      grantor: grant.claims.grantor,
      manager: grant.claims.grantee,
      grantee: reg.grantee,
      binding: { kind: "holder", matcher: holder },
      audience: grant.claims.audience,
      scopes,
      parent: objectHash(grant.warrant),
      status: { uri: reg.status.uri, idx: reg.status.idx },
    });
  }

  /**
   * The five objects an agent holds for `audience`, tilde-joined in bundle
   * order, for `DeviceAgent.addManagedGrant`:
   * `agent_record ~ manager_config_cert ~ registration ~ manager_grant ~ owner_config_cert`.
   */
  bundleFor({ audience, record, registration }) {
    const rec = claimsOf(record, TYP_AGENT_RECORD, "agent record");
    const grant = this.#grant(audience, rec.grantor);
    if (rec.parent !== objectHash(grant.warrant)) {
      throw new AgentError("agent record: its parent is not the manager grant held for this audience (sign a fresh record)");
    }
    this.#checkRegistration(registration, grant, rec.grantee);
    return [record, this.configCert, registration, grant.warrant, grant.ownerConfigCert].join("~");
  }
}
