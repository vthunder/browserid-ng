# Protocol v2 spikes

Throwaway code for stage 0 of `docs/plans/2026-12-06-key-agility-build-plan.md`
(bean `8i5q`). Detached from the cargo workspace; nothing here ships.

## Run

```
./setup.sh                       # copy sbo's vendored dnssec-prover and apply the patch
node node/spike.mjs gen          # writes out/node.json
ssh localtest 'cd <this dir> && cargo run -q -- crypto'        # writes out/rust.json
ssh localtest 'cd <this dir> && cargo run -q -- dns-live'      # needs network
ssh localtest 'cd <this dir> && cargo run -q -- dns-attester'
node node/spike.mjs verify
```

## Results (2026-12-06, rustc 1.93, Node 25.2.1 / OpenSSL 3.6.2)

**ML-DSA-44.** RustCrypto `ml-dsa` 0.1.2 and `fips204` 0.5.0 agree with each
other and with Node in both directions. From the seed in
draft-westerbaan-dnssec-mldsa-04 section 6 we reproduce the draft's key tag
(59829) and DS digest.

**RSA-PSS 3072.** A signature made with WebCrypto (Node's implementation,
non-extractable key, salt 32) verifies in `ring` from the bare modulus with
exponent 65537. Not yet repeated from a real browser.

**DNSSEC algorithm 18.** `dnssec-prover-alg18.patch` (about 100 lines against
sbo's vendored copy) adds ML-DSA-44 verification. With it:

- Cloudflare's live test zone `valid.mldsa44.dnstest.dev` validates against
  the IANA root (chain uses algorithms 8, 13 and 18).
- A self-made attester zone at the root name validates against its own
  anchor, is rejected against the IANA root, and is rejected when altered.
- The patch also fixes an upstream loop: a proof that ends in the root zone
  ran until the step limit and failed.

Not done: denials. The prover has no way to return a proven non-existence;
that needs new code.

**Sizes.**

| Thing | Size |
|---|---|
| Presentation today (Ed25519) | 1,836 chars |
| Presentation, RSA device keys, ML-DSA issuer | 10,252 chars |
| Presentation, ML-DSA device keys and issuer | 18,966 chars |
| Issuer typed key | 1,758 chars |
| `_browserid` record with one key | 85 chars |
| Attester proof (TXT, DNSKEY, two RRSIGs) | 6,372 bytes, 8,496 chars base64 |
| Real-DNS proof for the Cloudflare test name | 15,747 bytes |
| Worst-case sbo header block (ML-DSA presentation, two inline evidence payloads, envelope key and signature) | about 47 KiB |
