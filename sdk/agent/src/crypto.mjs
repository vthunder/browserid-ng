// Keys and JWS for @browserid-ng/agent, matching browserid-core (protocol v2 §2).
//
// A public key is the typed string `<algorithm>:<base64url raw key>`:
//   mldsa44             ML-DSA-44 (FIPS 204), JWS alg "ML-DSA-44". What agents hold.
//   rsa3072-pss-sha256  RSASSA-PSS, 3072-bit, salt 32, JWS alg "PS256". Browser keys;
//                       verified here, never generated.
// A JWS is b64u(header).b64u(payload).b64u(sig) over the first two segments.
// The verifier is given the key and rejects a header whose `alg` is not that
// key's; it never picks a key or an algorithm from the header.
//
// Needs node:crypto with ML-DSA (Node 24.7 or later).
import { createPrivateKey, createPublicKey, sign as nodeSign, verify as nodeVerify, createHash, constants } from "node:crypto";

export const MLDSA44 = "mldsa44";
export const RSA3072 = "rsa3072-pss-sha256";
const JWS_ALG = { [MLDSA44]: "ML-DSA-44", [RSA3072]: "PS256" };
const RAW_LEN = { [MLDSA44]: 1312, [RSA3072]: 384 };
const SIG_LEN = { [MLDSA44]: 2420, [RSA3072]: 384 };

// Seed-only PKCS#8 for ML-DSA-44 (RFC 9881): the 32-byte seed follows.
const MLDSA_PKCS8_PREFIX = Buffer.from("3034020100300b060960864801650304031104228020", "hex");

export const b64u = (buf) => Buffer.from(buf).toString("base64url");
export const b64uJson = (obj) => b64u(Buffer.from(JSON.stringify(obj)));
export const fromB64u = (s) => new Uint8Array(Buffer.from(s, "base64url"));

const typed = (algorithm, raw) => `${algorithm}:${b64u(raw)}`;
const digest = (typedKey) => createHash("sha256").update(typedKey, "utf8").digest();

/** `sha256:<base64url>` of the typed key string: what DNS and key statements carry. */
export const keyHash = (typedKey) => `sha256:${digest(typedKey).toString("base64url")}`;
/** `sha256:<base64url>` of a signed object's exact compact-JWS bytes: how an
 *  agent record names its parent (protocol §5; core `chain::object_hash`). */
export const objectHash = (encoded) => `sha256:${digest(encoded).toString("base64url")}`;
/** First 8 bytes of that hash, hex: the `kid` of an issuer-signed object. */
export const keyId = (typedKey) => digest(typedKey).subarray(0, 8).toString("hex");
/** The whole hash, base64url: the `kid` of a registry request proof. */
export const proofKid = (typedKey) => digest(typedKey).toString("base64url");

const STORED_PREFIX = `${MLDSA44}:`;

/** An ML-DSA-44 keypair. The seed is a PRIVATE field (audit 2026-11 W4-42):
 *  `util.inspect`, `console.log` and `JSON.stringify` print the public key
 *  only; the seed is reachable solely through `seed` / `stored`. */
export class KeyPair {
  #priv;
  #seed = null;
  constructor(privKeyObject, publicRaw) {
    this.#priv = privKeyObject;
    this.algorithm = MLDSA44;
    this.jwsAlg = JWS_ALG[MLDSA44];
    this.publicRaw = publicRaw; // Uint8Array(1312)
    this.publicKey = typed(MLDSA44, publicRaw); // the typed key string
  }

  /** From a 32-byte ML-DSA seed. */
  static fromSeed(seed) {
    const s = Buffer.from(seed);
    if (s.length !== 32) throw new Error("ML-DSA seed must be 32 bytes");
    const priv = createPrivateKey({ key: Buffer.concat([MLDSA_PKCS8_PREFIX, s]), format: "der", type: "pkcs8" });
    const publicRaw = Buffer.from(createPublicKey(priv).export({ format: "jwk" }).pub, "base64url");
    const kp = new KeyPair(priv, new Uint8Array(publicRaw));
    kp.#seed = new Uint8Array(s); // retained so the key can be persisted + reloaded
    return kp;
  }

  /** From the stored form, `mldsa44:<base64url seed>`. A bare value is a
   *  protocol v1 (Ed25519) key: it is refused, never reinterpreted. */
  static fromStored(stored) {
    if (typeof stored !== "string" || !stored.startsWith(STORED_PREFIX)) {
      throw new Error("stored key is not an mldsa44 key (a protocol v1 credential?): provision again");
    }
    return KeyPair.fromSeed(fromB64u(stored.slice(STORED_PREFIX.length)));
  }

  /** A fresh random keypair. */
  static generate() {
    const seed = new Uint8Array(32);
    globalThis.crypto.getRandomValues(seed);
    return KeyPair.fromSeed(seed);
  }

  /** The raw 32-byte seed — an explicit read. A copy. */
  get seed() {
    return this.#seed ? new Uint8Array(this.#seed) : undefined;
  }

  /** The form to persist: `mldsa44:<base64url seed>`. An explicit read. */
  get stored() {
    return this.#seed ? `${STORED_PREFIX}${b64u(this.#seed)}` : undefined;
  }

  toJSON() {
    return { publicKey: this.publicKey };
  }
  [Symbol.for("nodejs.util.inspect.custom")]() {
    return `KeyPair { keyId: '${keyId(this.publicKey)}' }`;
  }

  /** Raw signature (Uint8Array) over `message` (string or bytes). */
  signRaw(message) {
    const data = typeof message === "string" ? Buffer.from(message, "utf8") : Buffer.from(message);
    return new Uint8Array(nodeSign(null, data, this.#priv));
  }

  /** base64url signature. */
  sign(message) {
    return b64u(this.signRaw(message));
  }

  /** Build a compact JWS. `alg` is always this key's; a caller's `alg` is
   *  overwritten. */
  jws(header, payload) {
    const signingInput = `${b64uJson({ ...header, alg: this.jwsAlg })}.${b64uJson(payload)}`;
    return `${signingInput}.${this.sign(signingInput)}`;
  }
}

/** A public key for verification, from its typed string. */
export class PublicKey {
  #pub;
  constructor(algorithm, publicKeyObject, publicRaw) {
    this.#pub = publicKeyObject;
    this.algorithm = algorithm;
    this.jwsAlg = JWS_ALG[algorithm];
    this.publicRaw = publicRaw;
    this.publicKey = typed(algorithm, publicRaw);
  }

  /** Parse `<algorithm>:<base64url>`. Unknown algorithms, wrong lengths and
   *  non-canonical encodings throw. */
  static parse(typedKey) {
    if (typeof typedKey !== "string") throw new Error("public key must be a typed key string");
    const i = typedKey.indexOf(":");
    const algorithm = i < 0 ? "" : typedKey.slice(0, i);
    if (!(algorithm in JWS_ALG)) throw new Error(`unknown key algorithm '${algorithm}'`);
    const raw = Buffer.from(typedKey.slice(i + 1), "base64url");
    if (raw.length !== RAW_LEN[algorithm] || typed(algorithm, raw) !== typedKey) {
      throw new Error(`malformed ${algorithm} key`);
    }
    let jwk;
    if (algorithm === MLDSA44) {
      jwk = { kty: "AKP", alg: "ML-DSA-44", pub: b64u(raw) };
    } else {
      if (!(raw[0] & 0x80) || !(raw[raw.length - 1] & 1)) throw new Error("RSA modulus must be exactly 3072 bits and odd");
      jwk = { kty: "RSA", n: b64u(raw), e: "AQAB" };
    }
    return new PublicKey(algorithm, createPublicKey({ format: "jwk", key: jwk }), new Uint8Array(raw));
  }

  /** Verify a base64url signature over `message`. */
  verify(message, sigB64u) {
    const data = typeof message === "string" ? Buffer.from(message, "utf8") : Buffer.from(message);
    const sig = Buffer.from(fromB64u(sigB64u));
    if (sig.length !== SIG_LEN[this.algorithm]) return false;
    if (this.algorithm === MLDSA44) return nodeVerify(null, data, this.#pub, sig);
    return nodeVerify("sha256", data, { key: this.#pub, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, sig);
  }
}

/** A short, human-comparable fingerprint of a typed public key: the first 3
 *  bytes of its key hash as "4F-2A-9C". The broker computes the same value to
 *  show on the pairing page for confirmation. */
export function fingerprint(typedKey) {
  return [...digest(typedKey).subarray(0, 3)].map((b) => b.toString(16).padStart(2, "0").toUpperCase()).join("-");
}

/** Decode a JWS payload segment (no signature verification). */
export function decodeJwtClaims(token) {
  const parts = token.split(".");
  if (parts.length < 2) throw new Error("not a JWS");
  return JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
}

/** Verify a JWS against a PublicKey: the header's `alg` must be the key's,
 *  and the signature must verify over `header.payload`. */
export function verifyJws(token, publicKey) {
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  let header;
  try {
    header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
  } catch {
    return false;
  }
  if (header?.alg !== publicKey.jwsAlg) return false;
  return publicKey.verify(`${parts[0]}.${parts[1]}`, parts[2]);
}
