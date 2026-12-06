# Moving off Ed25519: investigation brief

Status: rough plan for a discussion session. Not a design and not build
instructions. Related beans: `1k25` (post-quantum readiness), `hd63`
(signature algorithm agility).

## Decisions already made (Dan, 2026-12-06)

- Working assumption: elliptic-curve signatures (Ed25519, P-256, secp256k1)
  are unsafe. RSA is considered sound for now.
- Order of work: algorithm agility and key rotation first, then switch.
- First target is **RSA**, because WebCrypto supports it natively with
  non-extractable keys. A second switch (post-quantum or hybrid) is expected
  later, so the first switch must leave the next one cheap.
- A **clean protocol break** is acceptable. No coexistence of old and new
  verifiers is required.
- **DNSSEC stays** the trust root, on an RSA chain if that is possible.
- Scope is the **full stack**: browserid-ng, sbo, mingo, browserid-pay,
  browserid-bsky, and the wallets and SDKs.

## What the code looks like today

From a read-only survey on 2026-12-06 (not line-by-line verified):

- Every signature is Ed25519. The algorithm is fixed in the types: 32-byte
  public keys, 64-byte signatures, a literal `EdDSA` JWS header
  (`browserid-core/src/keys.rs`, `jws.rs`, `assertion.rs`). Anything else is
  rejected at parse.
- The spec fixes the algorithm (`docs/specs/browserid-ng-protocol.md` §2) and
  rejects JWK-style keys because a per-key `alg` field is attacker-controlled.
- Long-lived keys: the broker key (env var or `broker-key.json`) and one key
  per hosted-IdP tenant (sealed in the database). Neither can be rotated. The
  broker key also signs the hosted-IdP session cookie; tenant key bytes feed
  the holder-ID derivation.
- Short-lived keys: browser device and config keys (WebCrypto, non-extractable,
  IndexedDB; certificates 90 days), access keys (fresh per mint, 24 hours),
  registry login keys (90 days), agent and desktop wallet keys.
- Discovery: one `_browserid.<domain>` TXT record, DNSSEC-validated by a
  public resolver over DNS-over-TLS (AD flag). A record with an unknown
  algorithm, or two records at one name, is treated as bogus.
- No key ids on certificates, no key sets, no overlap window. Host
  certificates (rotation without a DNS change) are specified but not built.
- SBO envelopes reuse the access key, encoded `ed25519:<hex>`, so sbo and
  mingo are coupled to the same key type.
- Most SDKs do no cryptography (they call the hosted `/verify`). Signing code
  lives in `browserid-core`, the browser keystore, `sdk/agent`, `wallet`, and
  the menubar prototype.
- Transports that carry signatures in URLs or cookies: `#browserid=` and
  `#device_cert=` fragments, the form-encoded `assertion=` grant, the
  hosted-IdP cookie, localStorage warrants.
- DNSSEC as deployed: the root and the TLDs in use (`me`, `org`, `fyi`,
  `place`) sign with RSA (algorithm 8). The zones themselves are signed with
  ECDSA P-256 (algorithm 13) by the current DNS host.

## Questions to investigate

### A. Agility without algorithm confusion

- How is the algorithm chosen? Options to compare: a protocol-version suite
  (one fixed algorithm set per version), an algorithm named only by the trust
  root (the DNS record) and inherited down the chain, or a per-key field.
  The spec's objection is to the last one; the first two keep its point.
- Does every signed object need to state its suite, or is it implied by the
  certificate chain it hangs from?
- What does the clean break look like on the wire (`v=browserid2`, new JWT
  `typ` values, new on-chain key prefix)?

### B. Key rotation

- Key ids and overlap windows for the broker and tenant keys.
- Whether to build host certificates now, since they give rotation without a
  DNS change and are already specified.
- What rotation does to things derived from keys: hosted-IdP cookies, holder
  IDs, status lists, issued certificates still in their validity period.

### C. RSA specifics

- Key size and scheme (RSA-PSS or PKCS#1 v1.5; 2048, 3072 or 4096).
- Browser key generation cost. Access keys are generated fresh for every
  mint; RSA generation is far slower than Ed25519. Measure on phones. Decide
  whether access keys should be reused or pooled.
- Size growth through each transport listed above, and through DNS (the TXT
  record) and the hosted-IdP cookie.
- Rust and Node library choices, and their audit status.

### D. DNSSEC on RSA

- Whether the zones can be signed with RSA: which DNS hosts offer algorithm 8,
  or whether to self-host signing.
- Whether the verifier should check the chain's algorithms itself. Today it
  trusts a public resolver's AD flag and never sees them.
- The DNS-over-TLS hop to the resolver: its certificate and key exchange.

### E. The rest of the stack

- sbo: on-chain key and signature encoding, verification cost and fees with
  RSA-sized keys, the zkVM verifier, existing on-chain data signed with
  Ed25519.
- mingo and browserid-pay: where they sign or verify on their own, and
  browserid-pay's X25519 use.
- browserid-bsky: the AT Protocol mandates secp256k1 and P-256. Decide whether
  that component is out of scope, isolated, or dropped.
- Wallets and the agent SDK: stored credentials that would need re-issuing.

### F. Migration mechanics

- Order of releases across repos, and what breaks for existing users, tenants,
  devices and agents at the cutover.
- Test vectors, conformance suites and fuzz targets that pin Ed25519.
- What to publish to third-party verifiers before the break.

### G. Keeping the next switch cheap

- Check the agility design against ML-DSA sizes (public key about 1.3 KB,
  signature about 2.4 KB) so the second switch does not need another break.
- Browser support for post-quantum signatures: WebCrypto status, and what a
  WASM implementation would cost in key protection.

## Suggested shape of the next session

1. Confirm or correct the survey facts above against the code.
2. Work through A and B to a design sketch, since everything else hangs off
   them.
3. Time-box C and D as experiments (browser keygen timings, a DNS host that
   signs with RSA).
4. Decide the fate of browserid-bsky and the sbo on-chain format.
5. Only then write a build plan.

## Findings so far (2026-12-06)

### C. Browser RSA (bean `pziy`, bench at `prototypes/rsa-bench/`)

iPhone 13 Pro, iOS 18.7, WebKit in-app view, full run. Only device measured;
no Android or slow-phone data yet.

- All RSA variants generate non-extractable, refuse export, and survive an
  IndexedDB round trip. ML-DSA is not supported in this WebKit.
- Key generation, ms (median / p90 / max): 2048: 57 / 99 / 124 (n=20);
  3072: 243 / 400 / 400 (n=10); 4096: 427 / 1642 / 1642 (n=6). Page never
  stalled (3 ms).
- Sign, ms: 1.3 (2048), 3.3 (3072), 7.1 (4096). Verify under 0.3 everywhere.
  PKCS#1 v1.5 and PSS cost the same.
- Mock chain (2 certs + warrant + assertion), chars: Ed25519 1202; RSA 2048
  3024; 3072 4158; 4096 5298; ML-DSA-44 18318; ML-DSA-65 25334 (last two
  measured under Node).

### D. DNSSEC (measured with dig / openssl s_client)

- Root: RSA-2048 KSK and ZSK. `me`, `org`, `fyi`, `place`: RSA-2048 KSK,
  **RSA-1024 ZSK**. The TLD link is the weakest RSA key in every chain and is
  outside our control.
- Our zones (browserid.me, sandmill.org, mingo.place): Namecheap DNS,
  algorithm 13 for KSK and ZSK.
- Managed DNS with algorithm 8: Google Cloud DNS (RSASHA256, KSK 2048, ZSK
  1024 or 2048; docs checked). Cloudflare and Azure sign with 13 only (docs
  checked). Route 53: 13 only (from memory, not re-checked). Otherwise
  self-host signing (Knot/BIND/PowerDNS).
- Namecheap takes a DS record with a selectable algorithm for custom-DNS
  domains; algorithm 8 specifically not confirmed.
- DNS-over-TLS hop: Cloudflare, Google and Quad9 all present ECDSA P-256
  certificates. Key exchange is X25519MLKEM768 at Cloudflare and Google.
  Under the working assumption the AD flag therefore rests on an elliptic
  curve signature whatever the zones use. The verifier has to validate the
  chain itself.
- Post-quantum DNSSEC: IANA assigned algorithm 18 to ML-DSA-44; 1.1.1.1
  validates it since 2026-09-10 (draft-westerbaan-dnssec-mldsa). No provider,
  TLD or the root signs with it yet.
