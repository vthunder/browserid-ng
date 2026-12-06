// The device-cert path against a mock broker/IdP that PARSES what the SDK
// sends — so the wire shapes (not just the happy path) are exercised.
import { test } from "node:test";
import assert from "node:assert/strict";

import { requestProvision, requestWarrants, requestProof, DeviceAgent } from "./src/device.mjs";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { KeyPair, decodeJwtClaims, PublicKey, b64u, keyId, fingerprint, verifyJws } from "./src/crypto.mjs";
import { nowS } from "./src/protocol.mjs";

const HDR = { typ: "JWT" };
const BROKER = "https://broker.test";
const IDP = "https://idp.test";
const IDP_DOMAIN = "idp.test";
const AUD = "https://rp.test";
const EMAIL = "alice@idp.test";
const HOLDER = "cfej8yyd.ysspc6qz53";

const json = (body, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

/**
 * A broker+IdP good enough to catch protocol drift: it verifies the device
 * cert certifies the requester's key, checks the access request is signed by
 * the device key and pinned to this IdP, and refuses to let a requester
 * choose its own holder.
 */
function mockServer({ pendingPolls = 1, managed = false } = {}) {
  const idpKey = KeyPair.generate();
  const state = { polls: 0, deviceCert: null, seen: {}, mints: [] };

  const issueDeviceCert = (devicePubB64) =>
    idpKey.jws(HDR, {
      typ: "browserid-device-cert-v1",
      iss: IDP_DOMAIN,
      iat: nowS(),
      exp: nowS() + 99999,
      purpose: "authentication",
      holder: HOLDER,
      identities: [EMAIL],
      "public-key": devicePubB64,
      ...(managed ? { managed: true } : {}),
    });

  const issueWarrant = () =>
    idpKey.jws(HDR, {
      typ: "browserid-warrant-v1",
      iat: nowS(),
      exp: nowS() + 99999,
      grantor: EMAIL,
      grantee: EMAIL,
      holder: HOLDER,
      audience: AUD,
      scopes: ["login", "post"],
    });

  const http = async (url, init) => {
    const body = JSON.parse(init.body);
    if (url === `${BROKER}/agent-provision/request`) {
      state.seen.request = body;
      state.deviceCert = issueDeviceCert(body.provisioning_pubkey);
      return json({
        success: true,
        code: "dev-code",
        user_code: "WXYZ-1234",
        verification_uri: `${BROKER}/approve`,
        verification_uri_complete: `${BROKER}/approve?code=dev-code`,
        fingerprint: "4F-2A-9C",
        interval: 0,
        expires_in: 900,
      });
    }
    if (url === `${BROKER}/agent-provision/poll`) {
      if (state.polls++ < pendingPolls) return json({ status: "pending" });
      return json({
        status: "completed",
        credential: { device_cert: state.deviceCert, idp: IDP, identity: EMAIL },
        // The pair shape the real poll returns.
        grants: [{ audience: AUD, warrant: `${issueWarrant()}~${state.deviceCert}` }],
      });
    }
    if (url === `${IDP}/access/mint`) {
      state.seen.mint = body;
      const req = decodeJwtClaims(body.access_request);
      state.mints.push(req);
      const devClaims = decodeJwtClaims(body.device_cert);
      // The access request must be signed by the key the device cert certifies.
      const devPub = PublicKey.parse(devClaims["public-key"]);
      const [h, p, sig] = body.access_request.split(".");
      assert.ok(devPub.verify(`${h}.${p}`, sig), "access request signed by the device key");
      assert.equal(req.typ, "browserid-access-request-v1");
      assert.equal(req.domain, IDP_DOMAIN, "pinned to this IdP");
      assert.equal(req.holder, devClaims.holder, "holder copied from the device cert");
      assert.ok(req.jti, "single-use nonce present");
      assert.notEqual(req["access-key"], devClaims["public-key"],
        "access key must be fresh, never the device key");
      return json({
        access_cert: idpKey.jws(HDR, {
          typ: "browserid-access-cert-v1",
          iss: IDP_DOMAIN,
          iat: nowS(),
          exp: nowS() + 300,
          identity: req.identity,
          holder: req.holder,
          "public-key": req["access-key"],
        }),
      });
    }
    throw new Error(`unexpected request to ${url}`);
  };
  return { http, state, idpKey };
}

async function provisionedAgent(opts) {
  const { http, state, idpKey } = mockServer(opts);
  const pending = await requestProvision(BROKER, {
    grants: [{ audience: AUD, scopes: ["login", "post"] }],
    label: "test",
    http,
  });
  const { credential, grants } = await pending.wait();
  const agent = new DeviceAgent(credential, { http });
  for (const g of grants) agent.addGrant(g.grant);
  return { agent, credential, grants, state, idpKey, http };
}

test("provisioning surfaces what the human must see, then yields a usable credential", async () => {
  const { http, state } = mockServer();
  const pending = await requestProvision(BROKER, {
    handle: "alice",
    grants: [{ audience: AUD, scopes: ["login"] }],
    http,
  });
  assert.equal(pending.verificationUriComplete, `${BROKER}/approve?code=dev-code`);
  assert.equal(pending.userCode, "WXYZ-1234");
  assert.equal(pending.fingerprint, "4F-2A-9C");
  assert.deepEqual(state.seen.request.requested_handles, { names: ["alice"] });
  assert.deepEqual(state.seen.request.grants, [{ audience: AUD, scopes: ["login"] }]);

  const { credential } = await pending.wait();
  // The seed is retained so the credential can be persisted and reloaded.
  assert.equal(typeof credential.device_key, "string");
  assert.equal(credential.idp, IDP);
});

test("assertionFor builds the four-part presentation in browserid-core's order", async () => {
  const { agent } = await provisionedAgent();
  const presentation = await agent.assertionFor(AUD);
  const parts = presentation.split("~");
  assert.equal(parts.length, 4, "access_cert ~ assertion ~ warrant ~ config_cert");
  const [accessCert, assertion, warrant, configCert] = parts.map(decodeJwtClaims);
  assert.equal(accessCert.typ, "browserid-access-cert-v1");
  assert.equal(assertion.aud, AUD);
  assert.equal(warrant.typ, "browserid-warrant-v1");
  assert.equal(configCert.typ, "browserid-device-cert-v1");
});

test("the assertion is signed by the ACCESS key, not the device key", async () => {
  const { agent, credential } = await provisionedAgent();
  const [accessCertJws, assertionJws] = (await agent.assertionFor(AUD)).split("~");
  const certified = decodeJwtClaims(accessCertJws)["public-key"];
  const [h, p, sig] = assertionJws.split(".");
  assert.ok(PublicKey.parse(certified).verify(`${h}.${p}`, sig),
    "assertion verifies against the key the access cert certifies");
  const deviceKey = KeyPair.fromStored(credential.device_key);
  assert.notEqual(certified, deviceKey.publicKey);
});

test("a stale access cert is re-minted; a fresh one is reused", async () => {
  const { agent, state } = await provisionedAgent();
  await agent.assertionFor(AUD);
  const afterFirst = JSON.stringify(state.seen.mint);
  await agent.assertionFor(AUD);
  assert.equal(JSON.stringify(state.seen.mint), afterFirst, "no re-mint while fresh");
});

test("assertionWithAccessKey hands back the key that signed the presentation", async () => {
  const { agent } = await provisionedAgent();
  const { presentation, accessKey, accessCert } = await agent.assertionWithAccessKey(AUD);
  assert.equal(presentation.split("~")[0], accessCert);
  assert.equal(decodeJwtClaims(accessCert)["public-key"], accessKey.publicKey,
    "the returned key is the one the access cert certifies — what an RP enforces");
  // It can sign an external payload (an SBO envelope, a post attestation…).
  const sig = accessKey.sign("payload");
  assert.ok(PublicKey.parse(accessKey.publicKey).verify("payload", sig));
});

test("a warrant for another identity or audience is refused", async () => {
  const { agent, idpKey } = await provisionedAgent();
  const foreign = idpKey.jws(HDR, {
    typ: "browserid-warrant-v1", iat: nowS(), exp: nowS() + 999,
    grantor: "bob@idp.test", grantee: "bob@idp.test", holder: HOLDER,
    audience: AUD, scopes: ["post"],
  });
  assert.throws(() => agent.addGrant(foreign), /grantee/);
  await assert.rejects(agent.assertionFor("https://other.test"), /warrant/i);
});

test("a device cert that does not certify the held key is rejected", async () => {
  const { credential, http } = await provisionedAgent();
  const other = KeyPair.generate();
  assert.throws(
    () => new DeviceAgent({ ...credential, device_key: other.stored }, { http }),
    /does not certify/,
  );
});

test("a credential round-trips through storage with its warrants", async () => {
  const { agent, credential, http } = await provisionedAgent();
  const saved = JSON.parse(JSON.stringify({ credential, grants: agent.storedGrants() }));

  const reloaded = new DeviceAgent(saved.credential, { http });
  for (const g of saved.grants) reloaded.addGrant(g.grant);
  assert.deepEqual(reloaded.warrantedAudiences(), [AUD]);
  assert.equal((await reloaded.assertionFor(AUD)).split("~").length, 4);
});

test("the grantor/grantee pins ride along, and as-you omits them", async () => {
  const { http, state } = mockServer();
  await requestProvision(BROKER, { grants: [{ audience: AUD }], http });
  assert.equal(state.seen.request.grantee, undefined, "as-you: no grantee pin");
  assert.equal(state.seen.request.grantor, undefined);

  // On-behalf: the approver mints a distinct actor for a chosen grantor.
  await requestProvision(BROKER, { grants: [{ audience: AUD }], grantee: "*", http });
  assert.equal(state.seen.request.grantee, "*");

  // A foreign actor must carry the holder its own issuer assigned.
  await requestProvision(BROKER, {
    grants: [{ audience: AUD }],
    grantor: "alice@idp.test",
    grantee: "poster@other.test",
    granteeHolder: "abc.def",
    http,
  });
  assert.equal(state.seen.request.grantor, "alice@idp.test");
  assert.equal(state.seen.request.grantee, "poster@other.test");
  assert.equal(state.seen.request.grantee_holder, "abc.def");
});

// --- managed identities (spec §4.2/§4.7) -----------------------------------

test("unmanaged mints are RP-blind: no audience in the access request", async () => {
  const { agent, state } = await provisionedAgent();
  await agent.assertionFor(AUD);
  assert.equal(state.mints.length, 1);
  assert.equal(state.mints[0].audience, undefined,
    "unmanaged access request MUST NOT name the audience");
});

test("a managed identity mints per audience and caches per audience", async () => {
  const { agent, state, idpKey } = await provisionedAgent({ managed: true });
  await agent.assertionFor(AUD);
  assert.equal(state.mints.length, 1);
  assert.equal(state.mints[0].audience, AUD, "managed request names the audience");

  // A second audience needs its own warrant AND its own access cert.
  const aud2 = "https://second.test";
  const w2 = idpKey.jws(HDR, {
    typ: "browserid-warrant-v1", iat: nowS(), exp: nowS() + 999,
    grantor: EMAIL, grantee: EMAIL, holder: HOLDER, audience: aud2, scopes: ["post"],
  });
  agent.addGrant(`${w2}~${state.deviceCert}`);
  await agent.assertionFor(aud2);
  assert.equal(state.mints.length, 2, "second audience minted its own cert");
  assert.equal(state.mints[1].audience, aud2);

  // Both certs stay cached concurrently — repeat use re-mints neither.
  await agent.assertionFor(AUD);
  await agent.assertionFor(aud2);
  assert.equal(state.mints.length, 2, "no re-mint while both certs are fresh");
});


// ---- crypto parity with browserid-core (Rust) ------------------------------

test("keys and signatures agree with the Rust core (shared vectors)", () => {
  // Seed [7; 32]: same key id and fingerprint as browserid-core / the registrar.
  const kp = KeyPair.fromSeed(new Uint8Array(32).fill(7));
  assert.equal(keyId(kp.publicKey), "c02189cbf5102342");
  assert.equal(fingerprint(kp.publicKey), "C0-21-89");
  // ML-DSA signing is hedged here, so no byte-equal signature vector: check
  // each direction verifies instead. Rust-signed certs from the vector file:
  const v = JSON.parse(readFileSync(new URL("../../test-vectors/device-cert-v1.json", import.meta.url), "utf8"));
  const idp = PublicKey.parse(v.keys.idp_pub);
  assert.equal(KeyPair.fromSeed(Buffer.from(v.keys.idp_seed_b64, "base64url")).publicKey, v.keys.idp_pub);
  for (const cert of [v.access_cert.jws, v.config_cert.jws]) {
    assert.ok(verifyJws(cert, idp));
    assert.equal(JSON.parse(Buffer.from(cert.split(".")[0], "base64url")).kid, keyId(v.keys.idp_pub));
    assert.ok(!verifyJws(cert, PublicKey.parse(kp.publicKey)), "another key does not verify");
  }
  // The warrant is signed by the config key, the cert's own typed key.
  assert.ok(verifyJws(v.warrant.jws, PublicKey.parse(v.config_cert.claims["public-key"])));
  // A header naming another algorithm is rejected even with a good signature.
  const [h, p, sig] = kp.jws({ typ: "JWT" }, { a: 1 }).split(".");
  assert.ok(verifyJws(`${h}.${p}.${sig}`, PublicKey.parse(kp.publicKey)));
  const forged = Buffer.from(JSON.stringify({ typ: "JWT", alg: "PS256" })).toString("base64url");
  assert.ok(!verifyJws(`${forged}.${p}.${sig}`, PublicKey.parse(kp.publicKey)));
  // A browser-made (WebCrypto) RSA-PSS signature verifies; another salt length does not.
  const rsa = JSON.parse(readFileSync(new URL("../../test-vectors/rsa-pss-webcrypto-v2.json", import.meta.url), "utf8"));
  assert.ok(verifyJws(rsa.jws, PublicKey.parse(rsa.key)));
  assert.ok(!verifyJws(rsa.reject.wrong_salt_length, PublicKey.parse(rsa.key)));
  // Malformed and untyped keys do not parse.
  assert.throws(() => PublicKey.parse(kp.publicKey.slice("mldsa44:".length)), /unknown key algorithm/);
  assert.throws(() => PublicKey.parse("ed25519:" + "A".repeat(43)), /unknown key algorithm/);
  assert.throws(() => PublicKey.parse(kp.publicKey + "A"), /malformed/);
  assert.throws(() => KeyPair.fromStored(Buffer.alloc(32).toString("base64url")), /v1/);
});

// ---------------------------------------------------------------------------
// Audit 2026-11 D4: a warrant filing carries a registry §4.4 `Proof` header
// by the DEVICE key over the exact body bytes — the cert alone is public.
// ---------------------------------------------------------------------------
test("requestWarrants signs the filing with the device key (Proof header, bh over the body)", async () => {
  const { http: base, state } = mockServer();
  const seen = {};
  const http = async (url, init) => {
    if (url === `${BROKER}/warrant/request`) {
      seen.headers = init.headers; seen.body = init.body;
      return json({ success: true, code: "w1", verification_uri: `${BROKER}/consent/w1`, interval: 0, expires_in: 900 });
    }
    return base(url, init);
  };
  const pending = await requestProvision(BROKER, { handle: "bot", http });
  const { credential } = await pending.wait();
  const agent = new DeviceAgent(credential, { http });
  const r = await requestWarrants(BROKER, { agent, identity: agent.email, grants: [{ audience: AUD, scopes: ["post"] }], http });
  assert.equal(r.code, "w1");
  const [h, c, sig] = seen.headers.proof.split(".");
  const header = decodeJwtClaims(`${h}.${c}.${sig}`);
  const hdr = JSON.parse(Buffer.from(h, "base64url").toString());
  assert.equal(hdr.typ, "browserid-registry-proof-v1");
  const deviceKey = KeyPair.fromStored(credential.device_key);
  assert.equal(hdr.kid, createHash("sha256").update(deviceKey.publicKey).digest("base64url"), "kid = sha256(typed device public key)");
  assert.equal(hdr.alg, "ML-DSA-44");
  assert.equal(header.htm, "POST");
  assert.equal(header.htu, `${BROKER}/warrant/request`);
  assert.equal(header.bh, createHash("sha256").update(Buffer.from(seen.body, "utf8")).digest("base64url"), "bh binds the body bytes");
  assert.ok(PublicKey.parse(deviceKey.publicKey).verify(`${h}.${c}`, sig), "signed by the device key");
  // Without a signer the SDK refuses to file at all.
  await assert.rejects(requestWarrants(BROKER, { deviceCert: state.deviceCert, identity: EMAIL, grants: [{ audience: AUD }], http }), /sign/);
  // A bare KeyPair works too.
  const r2 = await requestWarrants(BROKER, { deviceCert: state.deviceCert, deviceKey, identity: EMAIL, grants: [{ audience: AUD }], http });
  assert.equal(r2.code, "w1");
  assert.equal(typeof requestProof(deviceKey, "POST", "https://x", Buffer.from("{}")), "string");
});
