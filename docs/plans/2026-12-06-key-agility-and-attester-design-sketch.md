# Key agility, the DNSSEC bar, and the attester: design sketch

Status: review draft. Background and measurements are in
`2026-12-06-curve-free-signatures-investigation.md`. Beans: `hd63`, `1k25`,
`pziy`.

## Model

- **Issuer.** A domain's IdP. Publishes hashes of its keys in a
  `_browserid.<domain>` TXT record, and the keys themselves in its support
  document. The TXT record is all a domain needs. DNSSEC is optional.
- **Verifier.** A relying party, the hosted `/verify`, or the sbo attribution
  module. Learns an issuer's keys from a DNSSEC proof.
- **Real DNSSEC.** The chain from the IANA root to the issuer's record.
- **The bar.** The DNSSEC algorithms a real chain must use at every link to be
  trusted on its own. Initially ML-DSA-44 (DNSSEC algorithm 18). No chain
  meets it today.
- **Attester.** A service we run. It checks an issuer's record and re-signs
  it under its own key, in DNSSEC format. Verifiers pin its key as a second
  trust anchor.

One rule ties these together: **a real chain that meets the bar wins.
Otherwise the attester's proof is used.**

## Flows

### 1. A verifier checks a sign-in (live)

1. Fetch the real chain for `_browserid.<issuer>` and validate it locally.
   The resolver's AD flag is no longer trusted.
2. If the chain is valid and meets the bar, take the record from it.
3. Otherwise query the attester for the same name. Validate the answer under
   the pinned attester key. Take the record from it. This covers unsigned
   domains and chains below the bar alike.
4. If the attester proves there is no record, the domain has no issuer and
   falls to the fallback IdP. If neither source answers, reject.
5. Fetch the issuer's keys from its support document. Keep those whose hash
   is in the record.
6. Verify the bundle as today, with one change: each signature names a key
   id, and the verifier uses the algorithm bound to that key (flow 4).

A `host=` delegation triggers a second lookup. It runs steps 1 to 5
independently.

### 2. An offline verifier checks an archived object

The object carries one proof and the issuer key it names. The verifier
checks the key against the hash in the proven record. It accepts a real proof that meets
the bar, or an attester proof. It cannot know whether a stronger real chain
existed, so an attester proof is taken at face value. This is accepted.

### 3. A write lands on chain, and is replayed later

1. The writer attaches a proof, as today, plus the issuer key. It gets an
   attester proof by querying the attester and assembling the answer.
2. The attribution module picks the anchors and the bar in force at the
   write's inclusion time. All three are dated on-chain histories:
   `/sys/trust/dns-root` (exists), plus an attester key history and a bar
   history (new).
3. A real proof that meets the bar is accepted. An attester proof is accepted
   unless the domain is latched (flow 7).
4. Replay repeats steps 2 and 3 from chain state alone and gets the same
   answer. The histories start at the new genesis.

### 4. An issuer rotates its key

1. The issuer adds the new key to its support document, and its hash to the
   DNS record beside the old one.
2. It publishes a statement, signed by the old key, listing the new key set.
3. The attester sees both, re-signs the record, and logs it (flow 6).
4. The issuer starts signing with the new key. Objects name it by key id.
5. When everything signed by the old key has expired or been reissued, the
   issuer removes the old key from DNS.

### 5. The ecosystem changes algorithm

Same as flow 4. The new key has a different algorithm. Nothing else differs,
because a verifier never needs to be told which algorithm an object uses.

### 6. The attester signs a domain

1. Fetch the record from several network locations, querying the
   authoritative servers directly. Require agreement. If the domain is
   DNSSEC-signed, also require a valid chain; a broken chain is a refusal.
   An unsigned domain is accepted on agreement alone.
   Queries go over TCP. First attestation of a large mail provider's domain
   is held for manual review.
2. Compare with the last record it signed for this domain. A new key set is
   accepted at once if a previously attested key signed it (flow 4 step 2).
   Otherwise the attester denies the domain for 72 hours, then signs the new
   record. It logs the pending change and emails the contact address from
   the last attested support document. Restoring the old record cancels the
   change. A record that disappears and returns within 30 days is treated
   the same way.
3. Sign the record verbatim, valid for seven days. Renew daily.
4. Append the signed record and the evidence seen to a public append-only
   log, in the style of Certificate Transparency. The entry says whether the
   domain was signed.
5. For a name with no record, sign a denial in standard DNSSEC form. A record
   that disappears is denied at once. The old attestation is not left to
   expire.

### 7. A domain's real DNSSEC reaches the bar

Live verifiers pick it up at flow 1 step 2, with no release. On chain, anyone
may submit the real proof. From its inclusion until its signatures expire,
attester proofs for that domain are rejected. Submitting a fresh proof
extends this. If none is submitted, the latch releases at expiry.

### 8. The attester rotates its key

Verifiers pin a set of attester keys. A new key ships in a release and in the
on-chain history before the attester signs with it.

## Rules

**Typed keys.** A public key is written `<algorithm>:<base64url>` wherever it
appears: the support document, certificate claims, on chain (hex there, as
today). The
algorithm name fixes every parameter, for example `rsa3072-pss-sha256` or
`mldsa44`.

**Who binds the algorithm.** DNS binds it for issuer keys, because the hash
covers the typed key. The certificate
binds it for the key it certifies. A signed object carries a key id and an
`alg` header. The verifier checks `alg` equals the bound algorithm and never
selects by it.

**Key hash.** `sha256:<base64url>`, the SHA-256 of the typed key.

**Key ids.** The first 8 bytes of the key hash, in hex.

**DNS record.** `v=browserid2; key=<key hash>; key=<key hash>; host=<optional>`.
Any number of keys. About 60 characters each, whatever the algorithm.
`v=browserid1` records are ignored.

**Support document.** Gains `keys`, a list of typed keys. A key is trusted
only if its hash is in the proven record. Gains an optional `contact` email
address, which the attester remembers for key-change notices.

**Who is an issuer.** A domain with a `_browserid` record. DNSSEC is not
required. It is required only to stop relying on the attester.

**Accepted algorithms.** A list per protocol version, separate for
browser-held keys and server-held keys. Proposed start: RSA-PSS 3072 for
browser keys, ML-DSA-44 for issuer and attester keys.

**Precedence.** Real chain meeting the bar, else attester. A valid real chain
below the bar is never used directly by a verifier. It is evidence for the
attester only.

**The bar.** A constant in each protocol version. On chain it is a dated
history.

## What changes where

| Component | Change |
|---|---|
| `browserid-core` | Typed keys, key ids, verification dispatch by bound algorithm. |
| `browserid-dnssec` | Local chain validation, the bar, the attester anchor. |
| Broker | Several keys with overlap. Session cookie and holder ids stop depending on the signing key. FedCM route stops generating two keys per request. |
| Browser keystore, wallet, agent SDK | RSA keys. Access key generated when the dialog opens. |
| Attester (new) | DNS-format signer, multi-location checker, public log. |
| sbo | One envelope signature type serves every signer role, so the change is concentrated: typed keys and signatures in `sbo-core` crypto (shared by `sbo-wasm`), the wire spec's fixed sizes, an `SBO-Version` bump, the identity JWTs, key-file loaders. Attester key and bar histories. The latch, on the existing per-domain `/sys/dnssec/<domain>` object. Algorithm 18 in the vendored `dnssec-prover`. The unused BLS code can go. |
| mingo | Mostly dependency bumps. Own changes: the 32-byte access-key hand-off from the agent SDK into sbo, 64-byte placeholder signatures, `ed25519:` strings, hard-coded `"Ed25519"` in requests, the holder id sliced from key text, one WebCrypto Ed25519 call in `mingo-web`. New IdP, poster, sys, checkpoint and attestor keys. |
| browserid-pay | Same envelope and label changes as mingo. Indexer scorecards move to a typed key. The sealed-terms box moves from X25519 to ML-KEM-768, keeping ChaCha20-Poly1305, under a new scheme name. New custodian, judge, indexer and sys keys. |
| browserid-bsky | An ordinary issuer and relying party: new issuer key, new TXT record, updated crates. Its AT Protocol keys (account, PLC rotation, labeler, OAuth client) are not browserid keys and stay on curves. Bluesky handle ownership is therefore only as strong as the AT Protocol's own signatures. |

Facts from the survey that constrain the design:

- **The access key also signs the sbo envelope.** A browser write is therefore
  signed with RSA and an agent write with whatever the agent's access key
  uses. sbo must verify every accepted algorithm.
- **The hand-off is a raw 32-byte seed today.** Typed keys need a signer
  interface from the agent SDK instead of exported key bytes.
- **sbo ties a domain's root key to its `_browserid` key** by byte equality.
  This becomes "the signer key's hash is in the proven record".
- **Size.** The header block is capped at 64 KiB and holds the presentation
  and any inline proof. Estimated 15 to 30 KB with ML-DSA issuer signatures.
  Not measured.
- **Daemons replay and re-verify from genesis.** The cutover is a new
  genesis, so sbo drops Ed25519 verification entirely.
- **Release order.** browserid-ng, then sbo, then mingo and browserid-pay.
  Three different `browserid-core` revisions are pinned today and must move
  together.
- **Imposed from outside, unchanged:** Avail's own transaction signatures,
  and secp256k1 for the x402 payment rail if it is built.

## Cutover

A clean cutover with downtime. Old and new do not coexist. Every existing
certificate, warrant and stored credential dies at the switch.

Order:

1. Ship the attester and its log. Pin its key in the verifier release.
2. Release the broker, verifiers, SDKs and wallets together.
3. Issuers publish `v=browserid2` records (below).
4. The attester signs each record once it sees it.
5. Users and agents sign in again.

What each party changes:

| Party | Change |
|---|---|
| Our issuers (`browserid.me`, `mingo.place`) | Generate a new key. Replace the `_browserid` TXT record with the `v=browserid2` form. Set the new key in the app config. DNS first, then config. |
| Hosted-IdP tenants (for example `sandmill.org`) | The broker generates a new tenant key. The `/domains` page shows the new record. The tenant admin replaces the `_browserid` TXT record. `host=idp.browserid.me` stays. |
| Self-hosted issuers | Upgrade the IdP software, generate a new key, replace the TXT record. |
| New issuers | Publish the TXT record and the support document. No DNSSEC setup. |
| Relying parties on hosted `/verify` | Nothing. |
| Relying parties verifying locally | Upgrade the verifier library. It carries the attester key. |
| Users | Sign in again on each device. Devices re-enroll with new keys. |
| Agents | Re-provision. Stored device certs and warrants are void. |
| sbo repositories | New genesis for the mingo and browserid-pay repositories, with new sys, domain, checkpoint and attestor keys. Existing objects are not carried over. The repository name is also the warrant audience, so those strings move together. |

DNSSEC signing, DS records and the DNS host do not change for anyone. The
only DNS edit is the one TXT record.

Before cutover we publish the new record format, the attester key and log
address, and the cutover date.

## Open questions

None.

## Decision log

- 2026-12-06. Clean break; no coexistence with the Ed25519 protocol.
- 2026-12-06. The algorithm is bound to the key by whoever vouches for it.
- 2026-12-06. Real DNSSEC meeting the bar wins; otherwise the attester.
- 2026-12-06. Verifiers keep the full DNS and offline-proof machinery.
- 2026-12-06. The attester emits DNSSEC-format proofs under its own anchor.
- 2026-12-06. The on-chain latch releases when the real proof expires. No
  recovery mechanism for now.
- 2026-12-06. The attester keeps a public audit log. A chain is not required
  by the browserid protocol.
- 2026-12-06. The DNS re-hosting to RSA is on hold.
- 2026-12-06. Issuer and attester keys start on ML-DSA-44. zkVM cost does
  not drive this; the zkVM is not in use.
- 2026-12-06. Clean cutover with downtime. Operators get written
  instructions for the DNS change.
- 2026-12-06. DNS carries key hashes. Full keys are in the support document.
- 2026-12-06. The attester signs unsigned domains that publish a `_browserid`
  record. DNSSEC is needed only to stop relying on the attester.
- 2026-12-06. The attester signs denials. No record means no issuer.
- 2026-12-06. Unsigned domains: TCP queries, a hold list for large mail
  providers, and immediate denial when a record disappears. No waiting
  period before first attestation. The exposure matches TLS domain
  validation and is accepted.
- 2026-12-06. Browser keys are RSA-PSS 3072 without a slow-phone
  measurement. Generating the access key when the dialog opens is the hedge.
- 2026-12-06. browserid-bsky's AT Protocol keys are out of scope.
- 2026-12-06. A key change with no signed statement: 72 hours of denial,
  then the new record is signed. May be refined later, for example notice
  first and denial after 24 hours.
- 2026-12-06. Old-format provenance records on Bluesky are not preserved.
  Only test posts exist.
- 2026-12-06. New genesis for the sbo repositories at cutover. No Ed25519
  verification is kept.
- 2026-12-06. browserid-pay sealed terms move to ML-KEM-768 with
  ChaCha20-Poly1305, at cutover.
