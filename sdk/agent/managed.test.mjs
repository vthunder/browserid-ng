// Managed agents (protocol §5, §7.7; registry-api-v1 §5.7): the manager
// helper and the agent's seven-object presentation, against a fake registry
// and IdP that check what the SDK sends.
//
// The JS <-> Rust cross-check: the last test builds a whole chain from fixed
// keys at a fixed clock and compares it with test-vectors/managed-chain-v1.json,
// which browserid-agent/tests/managed_agents_test.rs verifies with
// browserid-core's ChainPresentation::verify_at. Regenerate the file with
//   UPDATE_VECTORS=1 node --test managed.test.mjs
// (ML-DSA signing is hedged, so signatures differ per run: the test pins
// each object's header and claims, and Rust checks the signatures). After
// regenerating, re-run `cargo test -p browserid-agent`.
import { test, mock } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";

import { DeviceAgent, AgentManager, AgentError, RequestError, AgentRecordExpiredError, objectHash, narrowingError } from "./index.mjs";
import { KeyPair, PublicKey, decodeJwtClaims, keyId, verifyJws } from "./src/crypto.mjs";
import { nowS } from "./src/protocol.mjs";

const VECTOR = new URL("./test-vectors/managed-chain-v1.json", import.meta.url);
const VECTOR_IAT = 1_800_000_000;

const OWNER = "dan@owner.example";
const OWNER_IDP = "owner.example";
const MANAGER = "manager@manager.example";
const MANAGER_IDP = "manager.example";
const AGENT = "dan+buyer@agents.example";
const AGENT_IDP = "agents.example";
const REGISTRY_HOST = "registry.example";
const REGISTRY = `https://${REGISTRY_HOST}`;
const STATUS = `${REGISTRY}/.well-known/browserid-status`;
const AUD = "https://rp.example";
const AGENT_HOLDER = "ag.one";
const DAY = 86_400;

const key = (seed) => KeyPair.fromSeed(new Uint8Array(32).fill(seed));
const KEYS = {
  ownerIdp: key(1), managerIdp: key(2), agentIdp: key(3), registry: key(4),
  ownerConfig: key(5), managerConfig: key(6), managerAuth: key(8), agentDevice: key(9),
};
const issuerHdr = (k) => ({ typ: "JWT", kid: keyId(k.publicKey) });
const HDR = { typ: "JWT" };
const sha256b64u = (s) => createHash("sha256").update(s).digest("base64url");
const typs = (presentation) => presentation.split("~").map((p) => decodeJwtClaims(p).typ);
const json = (body, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

const deviceCert = (idp, iss, purpose, holder, identity, subject, idx) =>
  idp.jws(issuerHdr(idp), {
    typ: "browserid-device-cert-v1",
    iss,
    iat: nowS(),
    exp: nowS() + 90 * DAY,
    purpose,
    holder,
    identities: [identity],
    "public-key": subject.publicKey,
    status: { uri: `https://${iss}/status`, idx },
  });

const CAP = { amount: "100.00", currency: "USD" };
const GRANT_SCOPES = ["manage:agents", "sign:sbo:post", { scope: "contract:deal", cap: CAP }];

/** A warrant from the owner, signed by the owner's config key. */
const warrant = ({ grantor = OWNER, grantee = MANAGER, holder = "mg.*", audience = AUD, scopes = GRANT_SCOPES, idx = 42, signer = KEYS.ownerConfig } = {}) =>
  signer.jws(HDR, {
    typ: "browserid-warrant-v2",
    iat: nowS(),
    exp: nowS() + 90 * DAY,
    grantor,
    grantee,
    binding: { kind: "holder", matcher: holder },
    audience,
    scopes,
    status: { uri: STATUS, idx },
  });

/**
 * The owner's registry, the agent's IdP, and everything else the flow needs.
 * The registry checks the manager's lane as registry-api-v1 §5.7 states it:
 * no session, the auth cert in the body, a `Proof` header by that cert's key
 * over the exact body bytes.
 */
function world() {
  const state = { calls: [], registrations: new Map(), nextIdx: 77, refuse: null };
  const ownerConfigCert = deviceCert(KEYS.ownerIdp, OWNER_IDP, "authorization", "br.main", OWNER, KEYS.ownerConfig, 2);
  const managerConfigCert = deviceCert(KEYS.managerIdp, MANAGER_IDP, "authorization", "mg.main", MANAGER, KEYS.managerConfig, 3);
  const managerAuthCert = deviceCert(KEYS.managerIdp, MANAGER_IDP, "authentication", "mg.main", MANAGER, KEYS.managerAuth, 4);
  const agentDeviceCert = deviceCert(KEYS.agentIdp, AGENT_IDP, "authentication", AGENT_HOLDER, AGENT, KEYS.agentDevice, 5);
  const grant = warrant();

  const checkLane = (url, init) => {
    const body = JSON.parse(init.body);
    const cert = decodeJwtClaims(body.device_cert);
    assert.equal(cert.purpose, "authentication", "the body carries the manager's AUTH cert");
    const [h, c, sig] = init.headers.proof.split(".");
    const hdr = JSON.parse(Buffer.from(h, "base64url").toString());
    const claims = JSON.parse(Buffer.from(c, "base64url").toString());
    assert.equal(hdr.typ, "browserid-registry-proof-v1");
    assert.equal(hdr.alg, "ML-DSA-44");
    assert.equal(hdr.kid, sha256b64u(cert["public-key"]), "kid = sha256(the auth cert's typed key)");
    assert.ok(PublicKey.parse(cert["public-key"]).verify(`${h}.${c}`, sig), "proof signed by the auth cert's key");
    assert.equal(claims.htm, "POST");
    assert.equal(claims.htu, url, "htu is the public origin plus the route path");
    assert.equal(claims.bh, sha256b64u(Buffer.from(init.body, "utf8")), "bh binds the exact body bytes");
    assert.ok(Math.abs(claims.iat - nowS()) <= 300 && claims.jti, "iat in the window, jti present");
    assert.equal(init.headers.authorization, undefined, "no session on the manager's lane");
    return { body, cert };
  };

  const http = async (url, init) => {
    if (url === `https://${AGENT_IDP}/access/mint`) {
      const req = decodeJwtClaims(JSON.parse(init.body).access_request);
      return json({
        access_cert: KEYS.agentIdp.jws(issuerHdr(KEYS.agentIdp), {
          typ: "browserid-access-cert-v1",
          iss: AGENT_IDP,
          iat: nowS(),
          exp: nowS() + DAY,
          identity: req.identity,
          holder: req.holder,
          "public-key": req["access-key"],
          status: { uri: `https://${AGENT_IDP}/status`, idx: 7 },
        }),
      });
    }
    if (url === `${REGISTRY}/api/v1/agents/register`) {
      const { body, cert } = checkLane(url, init);
      state.calls.push({ url, body });
      if (state.refuse) return json(state.refuse.body, state.refuse.status);
      // `renew` is sent only when it is asked for.
      assert.deepEqual(Object.keys(body).sort(), ["agent", "device_cert", ...(body.renew === true ? ["renew"] : []), "warrant"]);
      const g = decodeJwtClaims(body.warrant);
      assert.ok(cert.identities.includes(g.grantee), "the cert names the grant's grantee");
      const id = `${g.grantor}|${g.grantee}|${body.agent}`;
      if (!state.registrations.has(id)) {
        state.registrations.set(id, KEYS.registry.jws(issuerHdr(KEYS.registry), {
          typ: "browserid-agent-registration-v1",
          iss: REGISTRY_HOST,
          grantor: g.grantor,
          manager: g.grantee,
          grantee: body.agent,
          status: { uri: g.status.uri, idx: state.nextIdx++ },
          iat: nowS(),
        }));
      }
      return json({ registration: state.registrations.get(id) });
    }
    if (url === `${REGISTRY}/api/v1/agents/retire`) {
      const { body } = checkLane(url, init);
      state.calls.push({ url, body });
      assert.deepEqual(Object.keys(body).sort(), ["agent", "device_cert", "grantor", "manager"]);
      return new Response(null, { status: 204 });
    }
    throw new Error(`unexpected request to ${url}`);
  };

  const manager = new AgentManager({
    authCert: managerAuthCert,
    authKey: KEYS.managerAuth,
    configCert: managerConfigCert,
    configKey: KEYS.managerConfig.stored,
    grants: [`${grant}~${ownerConfigCert}`],
    http,
  });
  const credential = {
    device_key: KEYS.agentDevice.stored,
    agent_device_cert: agentDeviceCert,
    idp: `https://${AGENT_IDP}`,
    identity: AGENT,
  };
  const agent = new DeviceAgent(credential, { http });
  return { state, http, manager, agent, credential, grant, ownerConfigCert, managerConfigCert, managerAuthCert };
}

const RECORD_SCOPES = ["sign:sbo:post", { scope: "contract:deal", cap: CAP }];

/** Register the agent, sign its record, and return the five-object bundle. */
async function connect(w, { scopes = RECORD_SCOPES, validitySecs } = {}) {
  const registration = await w.manager.register(REGISTRY, AUD, AGENT);
  const record = w.manager.signRecord({ audience: AUD, agentIdentity: AGENT, holder: AGENT_HOLDER, scopes, registration, validitySecs });
  return { registration, record, bundle: w.manager.bundleFor({ audience: AUD, record, registration }) };
}

test("register posts the grant and the agent on the device-signed lane and returns the registration", async () => {
  const w = world();
  const registration = await w.manager.register(`${REGISTRY}/`, AUD, AGENT);
  assert.deepEqual(w.state.calls[0].body, { device_cert: w.managerAuthCert, warrant: w.grant, agent: AGENT });
  const r = decodeJwtClaims(registration);
  assert.equal(r.typ, "browserid-agent-registration-v1");
  assert.deepEqual([r.grantor, r.manager, r.grantee], [OWNER, MANAGER, AGENT]);
  // A second register returns the same registration (one per owner, manager, agent).
  assert.equal(await w.manager.register(REGISTRY, AUD, AGENT), registration);
  // The origin is normalised for the proof's htu: uppercase host, default port.
  assert.equal(await w.manager.register("https://REGISTRY.example:443", AUD, AGENT), registration);
  // Connecting a revoked agent again is asked for by name, never by default.
  await w.manager.register(REGISTRY, AUD, AGENT, { renew: true });
  assert.deepEqual(w.state.calls.map((c) => c.body.renew), [undefined, undefined, undefined, true]);
});

test("a registry refusal surfaces as a RequestError; a registration for another agent is not accepted", async () => {
  const w = world();
  w.state.refuse = { status: 422, body: { error: "invalid_warrant", reason: "not_passable" } };
  await assert.rejects(w.manager.register(REGISTRY, AUD, AGENT), (e) => {
    assert.ok(e instanceof RequestError);
    assert.equal(e.status, 422);
    assert.match(e.reason, /invalid_warrant: not_passable/);
    return true;
  });
  // A registry that answers with someone else's registration.
  const other = KEYS.registry.jws(issuerHdr(KEYS.registry), {
    typ: "browserid-agent-registration-v1", iss: REGISTRY_HOST, grantor: OWNER, manager: MANAGER,
    grantee: "mallory@agents.example", status: { uri: STATUS, idx: 9 }, iat: nowS(),
  });
  w.state.refuse = { status: 200, body: { registration: other } };
  await assert.rejects(w.manager.register(REGISTRY, AUD, AGENT), /is for 'mallory@agents.example'/);
  await assert.rejects(w.manager.register(REGISTRY, "https://elsewhere.example", AGENT), /no manager grant held/);
});

test("retire names the registration by owner, manager and agent", async () => {
  const w = world();
  assert.equal(await w.manager.retire(REGISTRY, { grantor: OWNER, agent: AGENT }), undefined);
  assert.deepEqual(w.state.calls[0].body, { device_cert: w.managerAuthCert, grantor: OWNER, manager: MANAGER, agent: AGENT });
});

test("signRecord signs exactly the claims browserid-core expects, with the config key", async () => {
  const w = world();
  const { registration, record } = await connect(w);
  const c = decodeJwtClaims(record);
  // Core refuses an unknown claim: these, and only these.
  assert.deepEqual(Object.keys(c), ["typ", "iat", "exp", "grantor", "manager", "grantee", "binding", "audience", "scopes", "parent", "status"]);
  assert.equal(c.typ, "browserid-agent-record-v1");
  assert.equal(c.exp - c.iat, DAY, "24 hours by default");
  assert.deepEqual([c.grantor, c.manager, c.grantee, c.audience], [OWNER, MANAGER, AGENT, AUD]);
  assert.deepEqual(c.binding, { kind: "holder", matcher: AGENT_HOLDER });
  assert.deepEqual(c.scopes, RECORD_SCOPES);
  // parent: sha256:<unpadded base64url> over the grant's compact JWS string.
  assert.equal(c.parent, `sha256:${sha256b64u(Buffer.from(w.grant, "utf8"))}`);
  assert.equal(c.parent, objectHash(w.grant));
  assert.match(c.parent, /^sha256:[A-Za-z0-9_-]{43}$/);
  assert.deepEqual(c.status, decodeJwtClaims(registration).status, "the registration's bit");
  assert.ok(verifyJws(record, PublicKey.parse(KEYS.managerConfig.publicKey)), "signed by the manager's config key");
  assert.deepEqual(JSON.parse(Buffer.from(record.split(".")[0], "base64url")), { typ: "JWT", alg: "ML-DSA-44" });
  const short = w.manager.signRecord({ audience: AUD, agentIdentity: AGENT, holder: AGENT_HOLDER, scopes: ["sign:sbo:post"], registration, validitySecs: 600 });
  assert.equal(decodeJwtClaims(short).exp - decodeJwtClaims(short).iat, 600);
});

test("signRecord checks narrowing against the manager grant before signing", async () => {
  const w = world();
  const registration = await w.manager.register(REGISTRY, AUD, AGENT);
  const sign = (scopes, over = {}) =>
    w.manager.signRecord({ audience: AUD, agentIdentity: AGENT, holder: AGENT_HOLDER, scopes, registration, ...over });
  assert.throws(() => sign(["sign:sbo:delete"]), /not in the manager grant/);
  assert.throws(() => sign(["manage:agents"]), /must not carry manage:agents/);
  assert.throws(() => sign(["contract:deal"]), /parameters unchanged/, "a parameter on the parent must be present");
  assert.throws(() => sign([{ scope: "contract:deal", cap: { amount: "500.00", currency: "USD" } }]), /parameters unchanged/, "a looser cap");
  // This SDK has no order for parameter families: a STRICTER cap is refused
  // too (the protocol would allow it; the Rust crate does).
  assert.throws(() => sign([{ scope: "contract:deal", cap: { amount: "50.00", currency: "USD" } }]), /requires equality/);
  assert.throws(() => sign([]), /at least one scope/);
  // Equal parameters pass, in any key order; a parameter the parent lacks may be added.
  sign([{ scope: "contract:deal", cap: { currency: "USD", amount: "100.00" }, max_duration: "P7D" }]);
  sign([{ scope: "sign:sbo:post", mode: "prompt" }]);
  assert.equal(narrowingError(["a"], ["a", "b"]), null);
  // The registration must be this agent's, and the grant must be held.
  assert.throws(() => sign(["sign:sbo:post"], { agentIdentity: "other@agents.example" }), /is for/);
  assert.throws(() => sign(["sign:sbo:post"], { audience: "https://elsewhere.example" }), /no manager grant held/);
});

test("a manager grant that cannot be passed on is refused; several owners at one audience need the grantor", async () => {
  const w = world();
  const pair = (over) => `${warrant(over)}~${w.ownerConfigCert}`;
  assert.throws(() => w.manager.addGrant(pair({ scopes: ["sign:sbo:post"] })), /does not carry manage:agents/);
  assert.throws(() => w.manager.addGrant(pair({ scopes: [{ scope: "manage:agents", mode: "prompt" }] })), /must be bare/);
  assert.throws(() => w.manager.addGrant(pair({ scopes: ["manage:agents", "as:dan@owner.example"] })), /as: scope/);
  assert.throws(() => w.manager.addGrant(pair({ grantee: "other@manager.example" })), /this manager is/);
  assert.throws(() => w.manager.addGrant(pair({ holder: "zz.*" })), /holder does not cover/);
  assert.throws(() => w.manager.addGrant(pair({ signer: KEYS.managerConfig })), /not signed by the owner config cert/);
  assert.throws(() => new AgentManager({ authCert: w.managerConfigCert, authKey: KEYS.managerConfig, configCert: w.managerConfigCert, configKey: KEYS.managerConfig }), /authentication cert/);
  assert.throws(() => new AgentManager({ authCert: w.managerAuthCert, authKey: KEYS.managerConfig, configCert: w.managerConfigCert, configKey: KEYS.managerConfig }), /does not certify the held key/);

  // A second owner at the same audience.
  const eveConfig = key(11);
  const eveCert = deviceCert(KEYS.ownerIdp, OWNER_IDP, "authorization", "br.eve", "eve@owner.example", eveConfig, 12);
  assert.deepEqual(
    w.manager.addGrant(warrant({ grantor: "eve@owner.example", signer: eveConfig, idx: 43 }), eveCert),
    { grantor: "eve@owner.example", audience: AUD },
  );
  await assert.rejects(w.manager.register(REGISTRY, AUD, AGENT), /name the grantor/);
  const reg = await w.manager.register(REGISTRY, AUD, AGENT, { grantor: "eve@owner.example" });
  // signRecord and bundleFor find the owner from the registration and the record.
  const record = w.manager.signRecord({ audience: AUD, agentIdentity: AGENT, holder: AGENT_HOLDER, scopes: ["sign:sbo:post"], registration: reg });
  assert.equal(decodeJwtClaims(record).grantor, "eve@owner.example");
  assert.equal(w.manager.bundleFor({ audience: AUD, record, registration: reg }).split("~")[4], eveCert);
  assert.ok(!JSON.stringify(w.manager).includes(KEYS.managerAuth.stored), "the keys are not printed");
});

test("an agent holding a managed grant presents seven objects in bundle order", async () => {
  const w = world();
  const { bundle, record, registration } = await connect(w);
  assert.deepEqual(bundle.split("~"), [record, w.managerConfigCert, registration, w.grant, w.ownerConfigCert]);
  assert.equal(w.agent.addManagedGrant(bundle), AUD);
  assert.ok(w.agent.isManagedGrant(AUD));
  assert.deepEqual(w.agent.warrantedAudiences(), [AUD]);
  assert.equal(w.agent.grantExpiry(AUD), decodeJwtClaims(record).exp, "the record's expiry");
  assert.equal(w.agent.grantExpiry("https://elsewhere.example"), undefined);

  const presentation = await w.agent.assertionFor(AUD);
  const parts = presentation.split("~");
  assert.equal(parts.length, 7);
  assert.deepEqual(parts.slice(2), bundle.split("~"), "the five held objects follow the actor, unchanged");
  assert.deepEqual(typs(presentation), [
    "browserid-access-cert-v1", undefined, "browserid-agent-record-v1", "browserid-device-cert-v1",
    "browserid-agent-registration-v1", "browserid-warrant-v2", "browserid-device-cert-v1",
  ]);
  const access = decodeJwtClaims(parts[0]);
  assert.equal(access.identity, AGENT);
  assert.equal(decodeJwtClaims(parts[1]).aud, AUD);
  assert.ok(verifyJws(parts[1], PublicKey.parse(access["public-key"])), "the assertion is signed by the access key");

  // Persistence: managed grants are stored apart from ordinary ones.
  assert.deepEqual(w.agent.storedGrants(), []);
  assert.deepEqual(w.agent.storedManagedGrants(), [{ audience: AUD, grant: bundle }]);
  const reloaded = new DeviceAgent(w.credential, { http: w.http });
  for (const g of w.agent.storedManagedGrants()) reloaded.addManagedGrant(g.grant);
  assert.equal((await reloaded.assertionFor(AUD)).split("~").length, 7);
});

test("addManagedGrant refuses a record for another identity, a mis-ordered bundle, and a mismatched one", async () => {
  const w = world();
  const { bundle, record, registration } = await connect(w);
  const [, mcc, , grant, occ] = bundle.split("~");

  // A record for another identity: this agent is not its grantee.
  const otherReg = await w.manager.register(REGISTRY, AUD, "other@agents.example");
  const otherRecord = w.manager.signRecord({ audience: AUD, agentIdentity: "other@agents.example", holder: AGENT_HOLDER, scopes: ["sign:sbo:post"], registration: otherReg });
  assert.throws(
    () => w.agent.addManagedGrant(w.manager.bundleFor({ audience: AUD, record: otherRecord, registration: otherReg })),
    /grantee is 'other@agents.example', this identity is 'dan\+buyer@agents.example'/,
  );
  // A record bound to another holder.
  const elsewhere = w.manager.signRecord({ audience: AUD, agentIdentity: AGENT, holder: "ag.two", scopes: ["sign:sbo:post"], registration });
  assert.throws(() => w.agent.addManagedGrant([elsewhere, mcc, registration, grant, occ].join("~")), /holder does not cover/);

  // Mis-ordered: every object present, in another order.
  assert.throws(() => w.agent.addManagedGrant([record, registration, mcc, grant, occ].join("~")), /expected the manager's config cert at position 2, found typ 'browserid-agent-registration-v1'/);
  assert.throws(() => w.agent.addManagedGrant([grant, occ, record, mcc, registration].join("~")), /expected an agent record at position 1/);
  assert.throws(() => w.agent.addManagedGrant([record, mcc, registration, occ, grant].join("~")), /position 4/);
  // The wrong number of objects: an ordinary pair, the whole presentation.
  assert.throws(() => w.agent.addManagedGrant(`${grant}~${occ}`), /five objects/);
  assert.throws(() => w.agent.addManagedGrant(`x~y~${bundle}`), /five objects/);
  assert.throws(() => w.agent.addManagedGrant("a~b~c~d~e"), /expected an agent record at position 1/);

  // Right types, wrong joins.
  const otherGrant = warrant({ idx: 99 });
  assert.throws(() => w.agent.addManagedGrant([record, mcc, registration, otherGrant, occ].join("~")), /parent is not the presented manager grant/);
  assert.throws(() => w.agent.addManagedGrant([record, mcc, otherReg, grant, occ].join("~")), /registration is not for this owner, manager and agent/);
  assert.throws(() => w.agent.addManagedGrant([record, occ, registration, grant, occ].join("~")), /not signed by the manager's config cert key/);
  assert.throws(() => w.agent.addManagedGrant([record, mcc, registration, grant, mcc].join("~")), /not signed by the owner's config cert key/);
  for (const e of [() => w.agent.addManagedGrant("a~b~c~d~e")]) assert.throws(e, AgentError);
  assert.deepEqual(w.agent.warrantedAudiences(), [], "nothing was held");
});

test("an agent record expires: the expiry is exposed and a fresh record replaces the held one", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: VECTOR_IAT * 1000 });
  const w = world();
  const first = await connect(w, { validitySecs: 3600 });
  w.agent.addManagedGrant(first.bundle);
  assert.equal(w.agent.grantExpiry(AUD), VECTOR_IAT + 3600);
  assert.equal((await w.agent.assertionFor(AUD)).split("~")[2], first.record);

  // Half an hour on, the manager reissues; the agent swaps the record in.
  t.mock.timers.setTime((VECTOR_IAT + 1800) * 1000);
  const second = await connect(w);
  assert.equal(second.registration, first.registration, "the registration outlives the record");
  w.agent.addManagedGrant(second.bundle);
  assert.equal(w.agent.grantExpiry(AUD), VECTOR_IAT + 1800 + DAY);
  assert.equal((await w.agent.assertionFor(AUD)).split("~")[2], second.record);

  // Past the record's life with no fresh one: refused before it is presented.
  t.mock.timers.setTime((VECTOR_IAT + 1800 + DAY + 1) * 1000);
  await assert.rejects(w.agent.assertionFor(AUD), AgentRecordExpiredError);
  // An expired record is refused on the way in, too.
  assert.throws(() => w.agent.addManagedGrant(first.bundle), /has expired/);
});

test("an ordinary grant and a managed grant for one audience: the most recently added wins", async () => {
  const w = world();
  const { bundle } = await connect(w);
  const direct = `${warrant({ grantee: AGENT, holder: AGENT_HOLDER, scopes: ["login"], idx: 50 })}~${w.ownerConfigCert}`;

  w.agent.addGrant(direct);
  const four = await w.agent.assertionFor(AUD);
  assert.deepEqual(four.split("~").slice(2), direct.split("~"), "an ordinary grant still presents four objects");
  assert.equal(four.split("~").length, 4);
  assert.ok(!w.agent.isManagedGrant(AUD));

  w.agent.addManagedGrant(bundle);
  assert.equal((await w.agent.assertionFor(AUD)).split("~").length, 7);
  assert.deepEqual(w.agent.storedGrants(), []);

  w.agent.addGrant(direct);
  assert.equal((await w.agent.assertionFor(AUD)).split("~").length, 4);
  assert.deepEqual(w.agent.storedManagedGrants(), []);
  assert.deepEqual(w.agent.warrantedAudiences(), [AUD]);
});

// ---- JS <-> Rust -----------------------------------------------------------

test("a JS-built chain is the one browserid-core verifies (shared vector)", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: VECTOR_IAT * 1000 });
  const w = world();
  const { bundle } = await connect(w);
  w.agent.addManagedGrant(bundle);
  const presentation = await w.agent.assertionFor(AUD);

  if (process.env.UPDATE_VECTORS) {
    mkdirSync(new URL("./test-vectors/", import.meta.url), { recursive: true });
    writeFileSync(VECTOR, JSON.stringify({
      note: "A managed agent's seven-object presentation built by @browserid-ng/agent (sdk/agent/managed.test.mjs) from fixed TEST-ONLY keys at a fixed clock. browserid-agent/tests/managed_agents_test.rs verifies it with browserid-core. Regenerate: UPDATE_VECTORS=1 node --test managed.test.mjs",
      version: 1,
      audience: AUD,
      at: VECTOR_IAT + 60,
      issuers: {
        [OWNER_IDP]: KEYS.ownerIdp.publicKey,
        [MANAGER_IDP]: KEYS.managerIdp.publicKey,
        [AGENT_IDP]: KEYS.agentIdp.publicKey,
      },
      registry: { host: REGISTRY_HOST, status_uri: STATUS, key: KEYS.registry.publicKey },
      expect: {
        owner: OWNER, actor: AGENT, manager: MANAGER,
        scopes: RECORD_SCOPES,
        registration_status: decodeJwtClaims(bundle.split("~")[2]).status,
      },
      agent: { credential: w.credential, holder: AGENT_HOLDER },
      managed_grant: bundle,
      presentation,
    }, null, 2) + "\n");
  }

  const v = JSON.parse(readFileSync(VECTOR, "utf8"));
  const [mine, theirs] = [presentation.split("~"), v.presentation.split("~")];
  assert.equal(theirs.length, 7);
  assert.deepEqual(typs(v.presentation), typs(presentation));
  // The five held objects are built from fixed keys at a fixed clock: what
  // this SDK signs today is, header and claims, what the vector holds
  // (ML-DSA signatures are hedged, so they differ per run). Byte for byte
  // for the certs, the registration and the grant; for the agent record,
  // the object AgentManager.signRecord produced, claim for claim in order,
  // except `parent`, which hashes the grant's signature too.
  const signed = (jws) => jws.split(".").slice(0, 2).join(".");
  for (let i = 3; i < 7; i++) {
    assert.equal(signed(mine[i]), signed(theirs[i]), `object ${i + 1} drifted from the vector: regenerate it and re-run the Rust test`);
  }
  assert.equal(mine[2].split(".")[0], theirs[2].split(".")[0], "the agent record's header");
  const [myRecord, theirRecord] = [decodeJwtClaims(mine[2]), decodeJwtClaims(theirs[2])];
  assert.equal(myRecord.parent, objectHash(mine[5]));
  assert.equal(theirRecord.parent, objectHash(theirs[5]));
  assert.equal(
    JSON.stringify({ ...myRecord, parent: null }), JSON.stringify({ ...theirRecord, parent: null }),
    "the agent record drifted from the vector: regenerate it and re-run the Rust test",
  );
  // The actor's two objects carry a fresh access key: same claims otherwise.
  const strip = ({ "public-key": _k, ...rest }) => rest;
  assert.deepEqual(strip(decodeJwtClaims(mine[0])), strip(decodeJwtClaims(theirs[0])));
  assert.deepEqual(decodeJwtClaims(mine[1]), decodeJwtClaims(theirs[1]));
  assert.equal(theirs.slice(2).join("~"), v.managed_grant);

  // The vector's own signatures hold, each under the key that should have made it.
  const k = (typed) => PublicKey.parse(typed);
  const [access, assertion, record, mcc, registration, grant, occ] = theirs;
  assert.ok(verifyJws(access, k(v.issuers[AGENT_IDP])));
  assert.ok(verifyJws(assertion, k(decodeJwtClaims(access)["public-key"])));
  assert.ok(verifyJws(mcc, k(v.issuers[MANAGER_IDP])));
  assert.ok(verifyJws(record, k(decodeJwtClaims(mcc)["public-key"])));
  assert.ok(verifyJws(registration, k(v.registry.key)));
  assert.ok(verifyJws(occ, k(v.issuers[OWNER_IDP])));
  assert.ok(verifyJws(grant, k(decodeJwtClaims(occ)["public-key"])));
  assert.equal(decodeJwtClaims(record).parent, objectHash(grant));

  // And a fresh agent takes the vector's five objects as they are.
  const again = new DeviceAgent(v.agent.credential, { http: w.http });
  assert.equal(again.addManagedGrant(v.managed_grant), v.audience);
});
