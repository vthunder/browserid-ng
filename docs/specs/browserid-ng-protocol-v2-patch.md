# browserid-ng protocol v2: spec patch

> **Status: merged** into `browserid-ng-protocol.md` on the `v2` branch
> (2026-12-07). Kept as the record of what changed from v1.
> Design and decisions: `docs/plans/2026-12-06-key-agility-and-attester-design-sketch.md`.
> Sections not listed here are unchanged.

## Replace §2. Cryptography & key formats

**Algorithms.** A verifier MUST reject any algorithm not in this table.

| Name | Scheme | JWS `alg` | Public key | Signature |
|---|---|---|---|---|
| `mldsa44` | ML-DSA-44 (FIPS 204), pure, empty context | `ML-DSA-44` | 1312 bytes | 2420 bytes |
| `rsa3072-pss-sha256` | RSASSA-PSS, SHA-256, MGF1-SHA-256, 32-byte salt, 3072-bit modulus, exponent 65537 | `PS256` | 384 bytes (modulus, big-endian) | 384 bytes |

**Which key may use which.**

| Key | Allowed |
|---|---|
| Issuer key (signs certs, status lists, key statements) | `mldsa44` |
| Device, config and access keys | `mldsa44`, `rsa3072-pss-sha256` |

**Typed key.** A public key is the string `<name>:<base64url>` of the raw
public key (unpadded). On chain the same key is `<name>:<hex>`. A bare key
with no algorithm name is invalid. An RSA key whose modulus is not exactly
3072 bits is invalid.

**Key hash.** `sha256:<base64url>` of the SHA-256 of the typed key string.

**Key id.** The first 8 bytes of that SHA-256, lowercase hex.

**Binding.** A key's algorithm is the name in its typed key. Whoever vouches
for the key vouches for the name: DNS for an issuer key (the hash covers the
typed key), the certificate for the key it certifies.

**JWS header.** `{"alg": <JWS alg>, "typ": "JWT"}`. An object signed by an
issuer key also carries `"kid": <key id>`. A verifier selects the key first
(by `kid`, or from the certificate), then MUST reject the object unless `alg`
equals the JWS `alg` of that key's algorithm. A verifier MUST NOT choose a
key or an algorithm from `alg`.

## Replace §3. Discovery & the trust root

**An issuer is a domain that publishes a `_browserid` record.** The record is
authenticated by real DNSSEC when the chain meets the bar, and by the
attester otherwise.

- **`_browserid.<domain>` TXT:**

  ```
  v=browserid2; key=<key hash>; key=<key hash>; host=<optional>
  ```

  One to four `key` fields. Exactly one `v=browserid2` record at the name;
  more than one ⇒ reject. Records with another `v` are ignored. A `key`
  whose hash scheme is unknown is ignored; a record left with no usable key
  ⇒ reject. DNSSEC is not required to publish the record.

- **`.well-known/browserid`** (§3.1) carries the issuer's typed keys. A key
  is an issuer key only if its hash is in the authenticated record.

### 3.2 Resolving an issuer

1. Obtain the DNSSEC chain for `_browserid.<domain>` and validate it locally
   against the IANA root. The resolver's AD flag MUST NOT be relied on.
2. If the chain is valid and **meets the bar** (§3.3), its answer is
   authoritative: the record, or an authenticated denial.
3. Otherwise query the attester (§3.4) for the same name and validate the
   answer under a pinned attester key. Its answer is authoritative: the
   record, or an authenticated denial.
4. An authenticated denial means the domain has no issuer (§8). Any other
   failure in step 3 (unreachable, invalid, expired) is a **hard reject**.
   It MUST NOT be read as a denial.
5. Fetch the support document from `host`, or from the domain if `host` is
   absent. Keep the `keys` whose hash is in the record. No key kept ⇒ reject.

A `host=` value is resolved by the same five steps, independently.

### 3.3 The bar

A chain meets the bar when every DNSKEY, DS and RRSIG on the path from the
root to the record uses DNSSEC algorithm 18 (ML-DSA-44). The bar is a
constant of this protocol version. A valid chain below the bar is never used
by a verifier.

### 3.4 The attester

The attester re-signs issuer records in DNSSEC format under its own key.

- **Form.** A zone at the root name, signed with DNSSEC algorithm 18. It
  serves `_browserid.<domain>` TXT records verbatim, with RRSIGs valid for
  at most 7 days, and NSEC denials for names with no record.
- **Anchor.** A verifier pins a set of attester keys. An answer is valid if
  it validates under any pinned key and the current time is inside the RRSIG
  validity window.
- **Access.** Standard DNS over TCP or TLS. Address and keys: Appendix B.

An attester MUST:

1. Read the record from the domain's authoritative servers, over TCP, from
   several network locations, and require agreement.
2. If the domain is DNSSEC-signed, require a valid chain. Refuse otherwise.
3. Accept a changed key set at once only with a **key statement** (§3.5)
   signed by a previously attested key. Without one, deny the domain for 72
   hours, then sign the new record. Restoring the previous record cancels
   the change. A record that disappears and returns within 30 days is a
   changed key set.
4. Deny a domain at once when its record disappears.
5. Append every signed record, denial of a previously attested domain, and
   pending change to a public append-only log, with the evidence seen.

### 3.5 Key statement

`browserid-key-statement-v1`, a JWS signed by an issuer key and served as
`key-statement` in the support document:

| Claim | Meaning |
|---|---|
| `typ` | `browserid-key-statement-v1`. |
| `iss` | The issuer domain. |
| `iat` | Issuance instant. |
| `keys` | The complete new set of key hashes, equal to the record's. |

## Amend §3.1 Support document

Add:

| Field | Meaning |
|---|---|
| `keys` | Array of typed keys (§2). REQUIRED. |
| `key-statement` | Optional. The current key statement (§3.5). |
| `contact` | Optional email address for attester notices. SHOULD NOT be at the issuer's own domain. |

Replace "The document carries no key" with: keys in the document are
untrusted until matched against the authenticated record (§3.2 step 5).

## Amend §4. Certificates

- "Every credential is an Ed25519 JWS" becomes "Every credential is a JWS
  (§2)".
- Every `public-key` claim, and the access request's `access-key`, is a
  typed key.
- Certs, status lists and key statements carry `kid` (§2).
- `typ` values are unchanged. A v1 object cannot verify: its issuer key is
  gone and its `public-key` is not a typed key.
- §4.4: a host certificate is signed by any key in the authenticated record.

## Amend §6.1 Verification algorithm

- Step 2: resolve each issuer by §3.2 instead of "via the authenticated
  DNSSEC record". "DNSSEC primary" becomes "issuer".
- Step 3: verify each cert under the issuer key its `kid` names. No such key
  in the resolved set ⇒ reject.
- Steps 4 and 6: verify under the typed key in the cert, with that key's
  algorithm.
- Verifiers SHOULD accept bundles of at least 32 KiB. (Estimate: about
  10 KiB with RSA device keys, about 18 KiB with ML-DSA device keys.)

## Replace §6.2 Offline verification

A certificate or bundle can be verified with no network fetch when
accompanied, for each issuer, by:

- a **proof**: an RFC 9102 chain for `_browserid.<issuer>` that is either a
  real chain meeting the bar, or an attester chain; and
- the **issuer's typed key** named by the cert's `kid`.

The verifier validates the proof against the IANA root or a pinned attester
key, checks the reference time against the RRSIG window, checks the key's
hash is in the record, and proceeds as in §6.1.

An offline verifier cannot tell whether a real chain meeting the bar existed
when an attester proof was made. It accepts the attester proof. A consumer
that needs more keeps its own state (the attribution module does, §10).

## Amend §6.3 Certificate status

"Verifies under the DNSSEC-published `_browserid` key of `uri`'s host"
becomes "verifies under an issuer key of `uri`'s host, resolved by §3.2 and
named by the list's `kid`".

## Amend §8. Fallback IdPs

- A domain has no primary when §3.2 yields an authenticated denial.
- "Any DNSSEC-publishing domain can run a fallback" becomes "any issuer can
  run a fallback". A fallback's own keys are resolved by §3.2.

## Amend §10 and Appendix A

- §10: "an `ed25519:` key" becomes "a typed key (`<name>:<hex>`)".
- Appendix A: "JWT + Ed25519 signatures" becomes "JWT signatures".

## New Appendix B. Reference attester

To be filled before cutover: DNS address, pinned keys, log address.

## Other specs affected

- `registry-api-v1.md` §3.2: the request proof's `alg` follows the device
  key's algorithm instead of `EdDSA`.
- `fallback-idp-api-v1.md`, `agent-provisioning-and-grant-api.md`: wherever
  a public key is carried, it is a typed key.
- sbo: the wire format and attribution specs (separate patch, in the sbo
  repo).
