// Spikes 1, 2 and 4, Node side. Usage: node node/spike.mjs gen | verify
// gen:    writes out/node.json (an ML-DSA-44 signature, a WebCrypto RSA-PSS
//         signature, and two full presentation bundles for size measurement)
// verify: checks the ML-DSA-44 signature Rust wrote to out/rust.json
import crypto from "node:crypto";
import fs from "node:fs";
const { subtle } = crypto.webcrypto;
const b64u = (b) => Buffer.from(b).toString("base64url");
const enc = (s) => Buffer.from(s, "utf8");

// --- typed keys (protocol v2 patch, section 2) ---
const typedKey = (name, raw) => `${name}:${b64u(raw)}`;
const keyHash = (typed) => crypto.createHash("sha256").update(typed).digest();
const kid = (typed) => keyHash(typed).subarray(0, 8).toString("hex");

function mldsaKey() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ml-dsa-44");
  const raw = Buffer.from(publicKey.export({ format: "jwk" }).pub, "base64url");
  return { name: "mldsa44", alg: "ML-DSA-44", raw, typed: typedKey("mldsa44", raw),
           sign: async (m) => crypto.sign(null, m, privateKey) };
}
async function rsaKey() {
  // Exactly what the browser keystore would do: non-extractable private key.
  const kp = await subtle.generateKey(
    { name: "RSA-PSS", modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    false, ["sign", "verify"]);
  const raw = Buffer.from((await subtle.exportKey("jwk", kp.publicKey)).n, "base64url");
  return { name: "rsa3072-pss-sha256", alg: "PS256", raw, typed: typedKey("rsa3072-pss-sha256", raw),
           sign: async (m) => Buffer.from(await subtle.sign({ name: "RSA-PSS", saltLength: 32 }, kp.privateKey, m)) };
}
async function jws(key, claims, withKid) {
  const header = { alg: key.alg, typ: "JWT", ...(withKid ? { kid: kid(key.typed) } : {}) };
  const input = `${b64u(enc(JSON.stringify(header)))}.${b64u(enc(JSON.stringify(claims)))}`;
  return `${input}.${b64u(await key.sign(enc(input)))}`;
}

// Claims copied from test-vectors/conformance-2026-11.json, with the
// public-key object replaced by a typed key.
async function bundle(issuer, mkDeviceKey) {
  const access = await mkDeviceKey(), config = await mkDeviceKey();
  const status = (idx) => ({ idx, uri: "https://browserid.me/.well-known/browserid-status" });
  const t = { iat: 1760000000, exp: 2075360000 };
  const accessCert = await jws(issuer, { ...t, holder: "br.main", identity: "user@example.com", iss: "browserid.me",
    "public-key": access.typed, status: status(7), typ: "browserid-access-cert-v1" }, true);
  const assertion = await jws(access, { aud: "https://rp.example", ...t });
  const warrant = await jws(config, { audience: "https://rp.example", binding: { kind: "holder", matcher: "br.*" }, ...t,
    grantee: "user@example.com", grantor: "user@example.com", scopes: [], status: status(42), typ: "browserid-warrant-v2" });
  const configCert = await jws(issuer, { ...t, holder: "br.main", identities: ["user@example.com"], iss: "browserid.me",
    "public-key": config.typed, purpose: "authorization", status: status(2), typ: "browserid-device-cert-v1" }, true);
  const parts = { accessCert, assertion, warrant, configCert };
  return { chars: Object.values(parts).join("~").length,
           parts: Object.fromEntries(Object.entries(parts).map(([k, v]) => [k, v.length])) };
}

const cmd = process.argv[2];
if (cmd === "gen") {
  const issuer = mldsaKey(), rsa = await rsaKey();
  const msg = "eyJhbGciOiJNTC1EU0EtNDQiLCJ0eXAiOiJKV1QifQ.eyJzcGlrZSI6Im5vZGUifQ";
  const out = {
    node: process.version, openssl: process.versions.openssl,
    mldsa: { pk: b64u(issuer.raw), msg, sig: b64u(await issuer.sign(enc(msg))) },
    rsa: { n: b64u(rsa.raw), msg, sig: b64u(await rsa.sign(enc(msg))) },
    record: `v=browserid2; key=sha256:${b64u(keyHash(issuer.typed))}; host=browserid.me`,
    sizes: {
      today_ed25519_chars: 1836,
      issuer_typed_key_chars: issuer.typed.length,
      rsa_typed_key_chars: rsa.typed.length,
      bundle_rsa_device_keys: await bundle(issuer, rsaKey),
      bundle_mldsa_device_keys: await bundle(issuer, async () => mldsaKey()),
    },
  };
  fs.writeFileSync("out/node.json", JSON.stringify(out, null, 1));
  console.log(JSON.stringify({ record: out.record, sizes: out.sizes }, null, 1));
} else if (cmd === "verify") {
  const r = JSON.parse(fs.readFileSync("out/rust.json", "utf8"));
  const pub = crypto.createPublicKey({ format: "jwk", key: { kty: "AKP", alg: "ML-DSA-44", pub: r.mldsa.pk } });
  const ok = crypto.verify(null, enc(r.mldsa.msg), pub, Buffer.from(r.mldsa.sig, "base64url"));
  const bad = crypto.verify(null, enc(r.mldsa.msg + "x"), pub, Buffer.from(r.mldsa.sig, "base64url"));
  console.log("node verifies rust ML-DSA-44 signature:", ok, "| rejects altered message:", !bad);
  process.exit(ok && !bad ? 0 : 1);
}
