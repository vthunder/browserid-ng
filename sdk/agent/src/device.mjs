// The device-cert agent path — the CURRENT protocol, mirroring the Rust
// browserid-agent crate (browserid-agent/src/lib.rs).
//
// The older provisioning-cert flow in agent.mjs (`/provision/endorse` +
// `/provision/mint`, agent certs) targets endpoints the broker no longer
// serves. This module is what talks to a live deployment:
//
//   1. requestProvision()  -> POST {broker}/agent-provision/request
//        returns an approval URL + user code + fingerprint. A HUMAN opens the
//        URL and approves; nothing proceeds without that.
//   2. pending.wait()      -> POST {broker}/agent-provision/poll until the
//        human resolves it. Yields the device credential + any warrants
//        granted in the same consent.
//   3. agent.mint()        -> POST {idp}/access/mint with a device-key-signed
//        access request; the IdP certifies a FRESH access key.
//   4. agent.assertionFor(audience) -> the four-part presentation an RP
//        verifies: access_cert ~ assertion ~ warrant ~ config_cert.
//
// The device key never leaves the process; only signed requests cross the
// wire. The assertion is signed with the ACCESS key (not the device key),
// which is what binds a presentation to the cert the IdP just issued.
import { KeyPair, PublicKey, b64u, b64uJson, proofKid, decodeJwtClaims, objectHash, verifyJws } from "./crypto.mjs";
import { createHash, randomBytes } from "node:crypto";
import {
  accessRequest, assertion as makeAssertion, accessPresentation, chainPresentation, nowS,
  identityEq, holderCovers, soleHolderMatcher,
  TYP_DEVICE_CERT, TYP_WARRANT, TYP_AGENT_RECORD, TYP_AGENT_REGISTRATION,
} from "./protocol.mjs";
import { AgentError, RequestError, NoWarrantError, AgentRecordExpiredError } from "./errors.mjs";

/** The five objects a managed agent holds for one audience, in bundle order
 *  after the actor (protocol §5, §7.7). */
const MANAGED_GRANT_ORDER = [
  ["an agent record", TYP_AGENT_RECORD],
  ["the manager's config cert", TYP_DEVICE_CERT],
  ["an agent registration", TYP_AGENT_REGISTRATION],
  ["the manager grant (a warrant)", TYP_WARRANT],
  ["the owner's config cert", TYP_DEVICE_CERT],
];

/** Re-mint the access cert when it expires within this margin (Rust: 60s). */
const ACCESS_REFRESH_MARGIN_S = 60;

const trim = (u) => String(u).replace(/\/$/, "");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function postJson(http, url, body, headers = {}) {
  const res = await http(url, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
  const json = await res.json().catch(() => ({}));
  return { res, json };
}

const REQUEST_PROOF_TYP = "browserid-registry-proof-v1";
const sha256b64u = (data) => createHash("sha256").update(data).digest("base64url");

/**
 * A registry-api-v1 §4.4 request proof, signed by `key`: a compact JWS
 * (`typ: browserid-registry-proof-v1`, `kid` = base64url(SHA-256(typed public
 * key))) over `{ htm, htu, iat, jti, bh }`, `bh` the base64url SHA-256 of
 * the exact body bytes. `/warrant/request` requires one by the agent's
 * device key (audit 2026-11 D4): the device cert alone is public — every
 * audience it was presented to has seen it — so without this anyone could
 * file consent requests in the agent's name.
 */
export function requestProof(key, method, htu, bodyBytes) {
  const kid = proofKid(key.publicKey);
  const claims = { htm: method, htu, iat: nowS(), jti: randomBytes(12).toString("hex") };
  if (bodyBytes != null) claims.bh = sha256b64u(bodyBytes);
  const signingInput = `${b64uJson({ alg: key.jwsAlg, typ: REQUEST_PROOF_TYP, kid })}.${b64uJson(claims)}`;
  return `${signingInput}.${key.sign(signingInput)}`;
}

/** Host of a URL — the `domain` an access request is pinned to. */
function urlHost(u) {
  try {
    return new URL(u).host;
  } catch {
    return String(u).replace(/^https?:\/\//, "").replace(/\/.*$/, "");
  }
}

// ---------------------------------------------------------------------------
// Provisioning: the human-in-the-loop half
// ---------------------------------------------------------------------------

/**
 * Ask a broker to provision a device identity. Returns a pending approval —
 * show `verificationUriComplete`, `userCode` and `fingerprint` to the human,
 * then await `wait()`. The fingerprint lets them confirm that the page they
 * opened belongs to the agent that asked.
 *
 * `grants` is `[{ audience, scopes: [...] }]` — permissions requested in the
 * same consent, so the human approves identity and authority in one step.
 *
 * WHO ACTS FOR WHOM — the two pins that decide it:
 * - `grantor`: the identity a write is ATTRIBUTED to. Omit (or `"*"`) to let
 *   the approver choose which of their identities delegates. Pass `"self"`
 *   to pin the minted agent identity itself (grantor == grantee — the agent
 *   acts as itself, never attributed to the human); combining `"self"` with
 *   an as-you `grantee` is contradictory and refused up front.
 * - `grantee`: the identity that ACTS. Omit for **as-you** (grantee ≡ grantor,
 *   which is what provisioning an account at an RP requires). Pass `"*"` to
 *   have the approver mint a distinct actor — that is what produces an
 *   ON-BEHALF-OF warrant. Pass a concrete id for a foreign actor, and then
 *   `granteeHolder` is required, since the warrant binds to that holder.
 *
 * `handle` is the browserid identity handle to request — NOT an application's
 * account name. Don't pass an RP-side handle here.
 *
 * `label` suggests the agent's display NAME (the human confirms or changes it
 * on the naming screen); `message` is the agent's own account of why it wants
 * the bundled grants — quoted on the permission screen, marked unverified.
 */
export async function requestProvision(
  broker,
  { handle, namespace, grants = [], label, message, grantor, grantee, granteeHolder, http = fetch } = {},
) {
  const deviceKey = KeyPair.generate();
  const body = {
    provisioning_pubkey: deviceKey.publicKey,
    grants: grants.map((g) => ({ audience: g.audience, scopes: g.scopes ?? [] })),
  };
  if (handle) body.requested_handles = { names: [handle] };
  if (namespace) body.namespace = namespace;
  if (label) body.label = label;
  if (message) body.message = message;
  if (grantor) body.grantor = grantor;
  if (grantee) body.grantee = grantee;
  if (granteeHolder) body.grantee_holder = granteeHolder;

  const base = trim(broker);
  const { res, json } = await postJson(http, `${base}/agent-provision/request`, body);
  if (!res.ok || json.success !== true) {
    throw new RequestError("provision request", res.status, json.reason || "no reason given");
  }
  const need = (k) => {
    const v = json[k];
    if (typeof v !== "string") throw new AgentError(`provision response missing ${k}`);
    return v;
  };
  return new PendingProvision({
    http,
    broker: base,
    deviceKey,
    code: need("code"),
    userCode: need("user_code"),
    verificationUri: need("verification_uri"),
    verificationUriComplete: need("verification_uri_complete"),
    fingerprint: need("fingerprint"),
    intervalSeconds: json.interval ?? 5,
    expiresInSeconds: json.expires_in ?? 900,
  });
}

/** An approval the human has not resolved yet. */
export class PendingProvision {
  constructor(fields) {
    Object.assign(this, fields);
  }

  /**
   * Poll until the human approves or refuses. Resolves to
   * `{ credential, grants }` — a SINGLE pickup, so persist the result before
   * doing anything that can fail.
   */
  async wait({ signal } = {}) {
    const url = `${this.broker}/agent-provision/poll`;
    const interval = Math.max(1, this.intervalSeconds) * 1000;
    for (;;) {
      if (signal?.aborted) throw new AgentError("provision wait aborted");
      const { res, json } = await postJson(this.http, url, { code: this.code });
      switch (json.status) {
        case "completed": {
          const cred = json.credential ?? {};
          const need = (k) => {
            if (typeof cred[k] !== "string") throw new AgentError(`poll credential missing ${k}`);
            return cred[k];
          };
          const credential = {
            device_key: this.deviceKey.stored,
            agent_device_cert: need("device_cert"),
            idp: need("idp"),
            ...(cred.access_mint ? { access_mint: cred.access_mint } : {}),
            ...(cred.identity ? { identity: cred.identity } : {}),
          };
          // A grant's `warrant` field carries `warrant~config_cert` (the
          // warrant plus the device cert it chains from), which is why it is
          // stored and re-split as a pair rather than a single JWS.
          const grants = (json.grants ?? [])
            .filter((g) => g?.audience && g?.warrant)
            .map((g) => ({ audience: g.audience, grant: g.warrant }));
          // Two-stage flow: the identity was approved but the permission
          // screen was declined — the credential is real, the grants aren't.
          return json.grants_denied
            ? { credential, grants, grantsDenied: json.grants_denied }
            : { credential, grants };
        }
        case "denied":
          throw new AgentError("the human refused the request");
        case "expired":
          // A policy refusal at the page can clear the record, so surface any
          // reason the server gave rather than reporting a bare timeout — that
          // masking cost a real diagnosis once.
          throw new AgentError(
            json.reason
              ? `the request was resolved without a credential: ${json.reason}`
              : "the approval expired before it was resolved",
          );
        case "failed":
          throw new AgentError(`provisioning failed: ${json.reason || "no reason given"}`);
        case "pending":
          await sleep(interval);
          continue;
        default:
          // 410 means the code is gone; other 4xx (except rate limiting) are
          // terminal. Anything else is transient — keep polling.
          if (res.status === 410) {
            throw new AgentError(
              json.reason
                ? `the request is gone: ${json.reason}`
                : "the approval expired before it was resolved",
            );
          }
          if (res.status >= 400 && res.status < 500 && res.status !== 429) {
            throw new RequestError("provision poll", res.status, json.reason || "no reason given");
          }
          await sleep(interval);
      }
    }
  }
}

/**
 * Ask for MORE warrants once already provisioned — a second consent round for
 * a new audience, authenticated by the device cert rather than a fresh
 * identity. Returns a pending approval whose `wait()` resolves to the granted
 * `[{ audience, grant }]`. (Registrar: `/warrant/request` + `/warrant/poll`;
 * note the status word here is "approved", not "completed".)
 *
 * `grantor` pins who the warrants attribute to (t1jp). Omit (or `"*"`) to let
 * the approver choose — the consent page offers the agent itself or any
 * identity they own. Pass `"self"` (or the agent's own email) to require the
 * agent acts as itself, or a concrete email to require that authority; an
 * unsatisfiable pin fails this call immediately rather than expiring.
 *
 * `returnUrl` asks the consent page to bounce the browser there after the
 * request resolves (the OAuth authorization-code lane). The registrar
 * ORIGIN-VALIDATES it against this requester — its origin must match the
 * identity's domain or a requested audience's origin — and refuses the whole
 * request otherwise.
 */
export async function requestWarrants(broker, { agent, deviceCert = agent?.deviceCert, deviceKey, identity, grants, label, message, grantor, returnUrl, http = fetch }) {
  const base = trim(broker);
  const url = `${base}/warrant/request`;
  const body = JSON.stringify({
    device_cert: deviceCert,
    identity,
    grants: grants.map((g) => ({ audience: g.audience, scopes: g.scopes ?? [] })),
    ...(label ? { label } : {}),
    ...(message ? { message } : {}),
    ...(grantor ? { grantor } : {}),
    ...(returnUrl ? { return_url: returnUrl } : {}),
  });
  // The filing is signed by the device key (audit 2026-11 D4): pass the
  // `DeviceAgent` (it signs without exposing the key) or the `KeyPair`.
  const bytes = Buffer.from(body, "utf8");
  let proof;
  if (agent) proof = agent.requestProof("POST", url, bytes);
  else if (deviceKey) proof = requestProof(deviceKey, "POST", url, bytes);
  else throw new AgentError("requestWarrants needs the agent (or its deviceKey) to sign the filing");
  const { res, json } = await postJson(http, url, body, { proof });
  if (!res.ok || json.success !== true) {
    throw new RequestError("warrant request", res.status, json.reason || "no reason given");
  }
  return new PendingWarrants({
    http,
    broker: base,
    code: json.code,
    verificationUri: json.verification_uri,
    verificationUriComplete: json.verification_uri_complete,
    intervalSeconds: json.interval ?? 5,
    expiresInSeconds: json.expires_in ?? 900,
  });
}

/** A warrant request the human has not resolved yet. */
export class PendingWarrants {
  constructor(fields) {
    Object.assign(this, fields);
  }

  async wait({ signal } = {}) {
    const url = `${this.broker}/warrant/poll`;
    const interval = Math.max(1, this.intervalSeconds) * 1000;
    for (;;) {
      if (signal?.aborted) throw new AgentError("warrant wait aborted");
      const { res, json } = await postJson(this.http, url, { code: this.code });
      if (json.status === "approved") {
        return (json.grants ?? [])
          .filter((g) => g?.audience && g?.warrant)
          .map((g) => ({ audience: g.audience, grant: g.warrant }));
      }
      if (json.status === "denied") {
        throw new AgentError(json.reason
          ? `the request was denied: ${json.reason}`
          : "the human refused the request");
      }
      if (res.status === 410) throw new AgentError("the request expired before it was resolved");
      if (res.status >= 400 && res.status < 500 && res.status !== 429) {
        throw new RequestError("warrant poll", res.status, json.reason || "no reason given");
      }
      await sleep(interval);
    }
  }
}

// ---------------------------------------------------------------------------
// The agent itself
// ---------------------------------------------------------------------------

/**
 * A headless agent holding a device credential. Mirrors Rust `DeviceAgent`:
 * identity and holder are read from the SIGNED device cert, never from
 * caller-supplied metadata.
 */
export class DeviceAgent {
  #deviceKey;
  // The credential holds the device key seed: a PRIVATE field (audit
  // 2026-11 W4-42) so `console.log(agent)` / util.inspect / JSON.stringify
  // never print it; `agent.credential` is an explicit read.
  #credential;
  // Access certs by audience. Unmanaged identities always use the "" slot
  // (one shared, audience-free cert — the mint stays RP-blind). A MANAGED
  // identity (device cert `managed: true`, spec §4.7) mints per audience so
  // the IdP can scope each cert; several concurrent certs may be held.
  #access = new Map(); // audienceKey -> { key, cert, claims }
  // audience -> { warrant, configCert, exp } (an ordinary grant) or
  // { managed: { record, managerConfigCert, registration, grant,
  // ownerConfigCert }, exp } (a managed grant). One slot per audience: the
  // most recently added wins.
  #grants = new Map();

  constructor(credential, { http = fetch } = {}) {
    this.#credential = credential;
    this.http = http;
    try {
      this.#deviceKey = KeyPair.fromStored(credential.device_key);
    } catch (e) {
      throw new AgentError(e.message);
    }
    this.deviceCert = credential.agent_device_cert;
    const claims = decodeJwtClaims(this.deviceCert);
    if (claims.typ !== "browserid-device-cert-v1") {
      throw new AgentError(`not a device cert: typ '${claims.typ}'`);
    }
    if (claims["public-key"] !== this.#deviceKey.publicKey) {
      throw new AgentError("device cert does not certify the held device key");
    }
    this.deviceCertClaims = claims;
    this.holder = claims.holder;
    this.email = credential.identity ?? claims.identities?.[0];
    if (!this.email) throw new AgentError("device cert has no identity");
    if (credential.identity && !authorizesIdentity(claims, credential.identity)) {
      throw new AgentError(`device cert does not authorize '${credential.identity}'`);
    }
    // The IdP is the SIGNED device cert's `iss` (audit 2026-11 W4-41) —
    // never the registrar's poll body. A credential `idp` is accepted only
    // when it names that host; the mint endpoint is checked the same way.
    if (typeof claims.iss !== "string" || !claims.iss) {
      throw new AgentError("device cert has no iss (the IdP that signed it)");
    }
    this.idpDomain = claims.iss;
    if (credential.idp != null && !hostMatches(credential.idp, claims.iss)) {
      throw new AgentError(`credential idp '${credential.idp}' does not match the device cert's iss '${claims.iss}'`);
    }
  }

  /** The device credential (explicit read; holds the device key seed). */
  get credential() {
    return this.#credential;
  }
  toJSON() {
    return { email: this.email, holder: this.holder, idpDomain: this.idpDomain, deviceCert: this.deviceCert, warrantedAudiences: this.warrantedAudiences() };
  }
  [Symbol.for("nodejs.util.inspect.custom")]() {
    return `DeviceAgent { email: '${this.email}', holder: '${this.holder}', idp: '${this.idpDomain}', warrants: ${this.warrantedAudiences().length} }`;
  }

  /** A §4.4 request proof by this agent's device key (see `requestProof`). */
  requestProof(method, htu, bodyBytes) {
    return requestProof(this.#deviceKey, method, htu, bodyBytes);
  }

  /**
   * Hold a warrant for its audience. Accepts either the two arguments or the
   * single `warrant~config_cert` string the provisioning poll returns.
   *
   * Checks what Rust `add_grant` checks: this agent must BE the warrant's
   * grantee (it is the actor that mints the access cert and signs), and the
   * warrant's holder must cover this agent's holder — catching a warrant
   * handed to the wrong agent before it fails opaquely at an RP.
   */
  addGrant(warrantOrPair, configCert) {
    let warrant = warrantOrPair;
    if (configCert === undefined) {
      const parts = String(warrantOrPair).split("~");
      warrant = parts[0];
      configCert = parts[1] ?? this.deviceCert;
    }
    const claims = decodeJwtClaims(warrant);
    const audience = claims.audience ?? claims.aud;
    if (!audience) throw new AgentError("warrant has no audience");
    if (claims.grantee && claims.grantee !== this.email) {
      throw new AgentError(
        `warrant grantee is '${claims.grantee}', this identity is '${this.email}'`,
      );
    }
    if (claims.holder && !holderMatches(claims.holder, this.holder)) {
      throw new AgentError("warrant holder does not cover this agent's holder");
    }
    this.#grants.set(audience, { warrant, configCert, exp: claims.exp });
    return audience;
  }

  /**
   * Hold a MANAGED grant for its audience (protocol §5, §7.7): what a
   * manager hands an agent it has registered. `bundle` is the five objects in
   * bundle order after the actor, tilde-joined, exactly as
   * `AgentManager.bundleFor` returns them:
   *
   *   agent_record ~ manager_config_cert ~ registration ~ manager_grant ~ owner_config_cert
   *
   * Presenting to that audience then composes the seven-object bundle.
   * Returns the audience.
   *
   * Checked on the way in: five objects of those types in that order; the
   * record's grantee is this agent's identity and its one holder entry covers
   * this agent's holder; the record names the presented manager grant as its
   * parent, and agrees with it and with the registration on owner, manager,
   * agent, audience and status; the record is signed by the manager's config
   * key and the grant by the owner's; the record has not expired. (The
   * issuers' signatures and the status bits are the verifier's to check.)
   *
   * An agent record is short-lived (24 hours): read `grantExpiry(audience)`
   * and call this again with a fresh bundle before then. Adding replaces.
   *
   * One grant is held per audience. An ordinary grant (`addGrant`) and a
   * managed grant for the same audience do not coexist: the most recently
   * added wins, simply.
   */
  addManagedGrant(bundle) {
    const parts = String(bundle).split("~");
    if (parts.length !== MANAGED_GRANT_ORDER.length) {
      throw new AgentError(
        `a managed grant is five objects (agent_record~manager_config_cert~registration~manager_grant~owner_config_cert), got ${parts.length}`,
      );
    }
    const claims = parts.map((p, i) => {
      let c;
      try { c = decodeJwtClaims(p); } catch { /* fall through */ }
      const [name, typ] = MANAGED_GRANT_ORDER[i];
      if (!c || typeof c !== "object" || c.typ !== typ) {
        throw new AgentError(`managed grant: expected ${name} at position ${i + 1}, found ${c?.typ ? `typ '${c.typ}'` : "something else"}`);
      }
      return c;
    });
    const [rec, mcc, reg, grant, occ] = claims;
    const [record, managerConfigCert, registration, grantJws, ownerConfigCert] = parts;
    const bad = (m) => new AgentError(`managed grant: ${m}`);

    if (!identityEq(rec.grantee, this.email)) {
      throw bad(`the agent record's grantee is '${rec.grantee}', this identity is '${this.email}'`);
    }
    const matcher = soleHolderMatcher(rec.binding);
    if (!matcher) throw bad("the agent record must carry exactly one holder entry");
    if (!holderCovers(matcher, this.holder)) throw bad("the agent record's holder does not cover this agent's holder");
    const audience = rec.audience;
    if (typeof audience !== "string" || !audience) throw bad("the agent record has no audience");
    if (grant.audience !== audience) throw bad("the agent record's audience is not the manager grant's");
    if (rec.parent !== objectHash(grantJws)) throw bad("the agent record's parent is not the presented manager grant");
    if (!identityEq(rec.grantor, grant.grantor)) throw bad("the agent record's grantor is not the manager grant's");
    if (!identityEq(rec.manager, grant.grantee)) throw bad("the agent record's manager is not the manager grant's grantee");
    if (!identityEq(reg.grantor, rec.grantor) || !identityEq(reg.manager, rec.manager) || !identityEq(reg.grantee, rec.grantee)) {
      throw bad("the registration is not for this owner, manager and agent");
    }
    if (!rec.status || !reg.status || rec.status.uri !== reg.status.uri || rec.status.idx !== reg.status.idx) {
      throw bad("the agent record's status is not the registration's");
    }
    if (mcc.purpose !== "authorization" || occ.purpose !== "authorization") {
      throw bad("both config certs must be authorization certs");
    }
    const signedBy = (jws, cert) => {
      try { return verifyJws(jws, PublicKey.parse(cert["public-key"])); } catch { return false; }
    };
    if (!signedBy(record, mcc)) throw bad("the agent record is not signed by the manager's config cert key");
    if (!signedBy(grantJws, occ)) throw bad("the manager grant is not signed by the owner's config cert key");
    if (!Number.isFinite(rec.exp) || rec.exp <= nowS()) throw bad("the agent record has expired");

    this.#grants.set(audience, {
      managed: { record, managerConfigCert, registration, grant: grantJws, ownerConfigCert },
      exp: rec.exp,
    });
    return audience;
  }

  /**
   * When the grant held for `audience` expires, in seconds since the epoch;
   * `undefined` when none is held. For a managed grant this is the AGENT
   * RECORD's `exp` (24 hours from signing): ask the manager for a fresh
   * record before then and `addManagedGrant` it. For an ordinary grant it is
   * the warrant's.
   */
  grantExpiry(audience) {
    return this.#grants.get(audience)?.exp;
  }

  /** Whether the grant held for `audience` is a managed one. */
  isManagedGrant(audience) {
    return !!this.#grants.get(audience)?.managed;
  }

  warrantedAudiences() {
    return [...this.#grants.keys()];
  }

  /** Held warrants in the `warrant~config_cert` form, for persistence — feed
   *  each `grant` back to `addGrant` after reloading the credential. */
  storedGrants() {
    return [...this.#grants.entries()].filter(([, g]) => !g.managed).map(([audience, g]) => ({
      audience,
      grant: `${g.warrant}~${g.configCert}`,
    }));
  }

  /** Held MANAGED grants as the five-object string, for persistence — feed
   *  each `grant` back to `addManagedGrant` (which refuses an expired one). */
  storedManagedGrants() {
    return [...this.#grants.entries()].filter(([, g]) => g.managed).map(([audience, { managed: m }]) => ({
      audience,
      grant: [m.record, m.managerConfigCert, m.registration, m.grant, m.ownerConfigCert].join("~"),
    }));
  }

  /** Whether this identity is managed (device cert `managed: true`). */
  get isManaged() {
    return this.deviceCertClaims?.managed === true;
  }

  /** The cache slot for `audience`: managed identities key per audience. */
  #audKey(audience) {
    return this.isManaged ? (audience ?? "") : "";
  }

  /** Mint (or re-mint) an access cert over a FRESH key. For a managed
   *  identity the request names the audience (spec §4.2) so the IdP can
   *  scope the cert; unmanaged requests stay audience-free (RP-blind). */
  async mint(audience) {
    const accessKey = KeyPair.generate();
    const jti = b64u(globalThis.crypto.getRandomValues(new Uint8Array(8)));
    const request = accessRequest(this.#deviceKey, {
      domain: this.idpDomain,
      identity: this.email,
      holder: this.holder,
      accessKey: accessKey.publicKey,
      jti,
      ...(this.isManaged && audience ? { audience } : {}),
    });
    const url = this.#mintUrl();
    const { res, json } = await postJson(this.http, url, {
      device_cert: this.deviceCert,
      access_request: request,
    });
    // Response shapes differ across IdPs (`{success, access_cert}` vs a bare
    // `{access_cert}`), so trust the cert's presence, not a `success` flag.
    const cert = typeof json.access_cert === "string" ? json.access_cert : null;
    if (!res.ok || !cert) {
      throw new RequestError("access mint", res.status, json.reason || json.error || "no reason given");
    }
    this.#access.set(this.#audKey(audience), { key: accessKey, cert, claims: decodeJwtClaims(cert) });
    return cert;
  }

  /** The mint endpoint: a poll-supplied `access_mint` or `<idp>/access/mint`,
   *  either way on the device cert's `iss` over https (loopback exempt) —
   *  a lying registrar cannot redirect device-key-signed requests elsewhere. */
  #mintUrl() {
    const c = this.#credential;
    // Scheme: the credential idp (already host-checked at construction; a
    // loopback dev IdP may be http), else https on the iss.
    const url = c.access_mint || (c.idp ? `${trim(c.idp)}/access/mint` : `https://${this.idpDomain}/access/mint`);
    let u;
    try { u = new URL(url); } catch { throw new AgentError(`access_mint '${url}' is not a URL`); }
    if (!hostMatches(url, this.idpDomain)) {
      throw new AgentError(`access_mint '${url}' is not on the device cert's iss '${this.idpDomain}'`);
    }
    if (u.protocol !== "https:" && !isLoopback(u.hostname)) {
      throw new AgentError(`access_mint '${url}' must be https`);
    }
    return url;
  }

  async #ensureFreshAccess(audience) {
    const deadline = nowS() + ACCESS_REFRESH_MARGIN_S;
    const cur = this.#access.get(this.#audKey(audience));
    if (!cur || (cur.claims.exp ?? 0) <= deadline) await this.mint(audience);
    return this.#access.get(this.#audKey(audience));
  }

  /**
   * The presentation for `audience`. Under an ordinary grant, four parts:
   * `access_cert ~ assertion ~ warrant ~ config_cert`. Under a managed grant
   * (`addManagedGrant`), seven: `access_cert ~ assertion ~ agent_record ~
   * manager_config_cert ~ registration ~ manager_grant ~ owner_config_cert`.
   * Re-mints the access cert if stale. Requires a held grant for the
   * audience; an expired agent record throws `AgentRecordExpiredError`.
   */
  async assertionFor(audience) {
    const access = await this.#ensureFreshAccess(audience);
    const grant = this.#grants.get(audience);
    if (!grant) throw new NoWarrantError(audience);
    if (grant.managed) {
      if (grant.exp <= nowS()) throw new AgentRecordExpiredError(audience);
      return chainPresentation({
        accessCert: access.cert,
        assertion: makeAssertion(access.key, audience),
        ...grant.managed,
      });
    }
    return accessPresentation({
      accessCert: access.cert,
      assertion: makeAssertion(access.key, audience),
      warrant: grant.warrant,
      configCert: grant.configCert,
    });
  }

  /**
   * A presentation PLUS the access key that signed it, so a caller can sign
   * an external payload with the same key the access cert certifies —
   * verifiers enforce `signer key == access cert key`. (Rust:
   * `assertion_with_access_seed`.)
   */
  async assertionWithAccessKey(audience) {
    const presentation = await this.assertionFor(audience);
    const access = this.#access.get(this.#audKey(audience));
    return { presentation, accessKey: access.key, accessCert: access.cert };
  }
}

const isLoopback = (h) => h === "localhost" || h === "127.0.0.1" || h === "[::1]" || h === "::1";
/** Does URL `u` sit on `domain` (a device cert `iss`)? Compared on the host
 *  with and without its port, case-folded, so `localhost:3000` and
 *  `idp.example` both pin. */
function hostMatches(u, domain) {
  let url;
  try { url = new URL(u); } catch { return false; }
  const d = String(domain).toLowerCase();
  return url.host.toLowerCase() === d || url.hostname.toLowerCase() === d;
}

/** A warrant's holder may be an exact holder or a `*`-suffixed prefix matcher. */
function holderMatches(matcher, holder) {
  return matcher.endsWith("*") ? holder.startsWith(matcher.slice(0, -1)) : matcher === holder;
}

/**
 * An AUTH cert mints exactly (spec §4.6, audit 2026-11 D1): the identity
 * must be named by the cert. A `+tag` agent holds its own cert naming the
 * sub-identity; a base cert no longer covers its tags for authentication.
 */
function authorizesIdentity(claims, identity) {
  return (claims.identities ?? []).some((id) => id === identity);
}
