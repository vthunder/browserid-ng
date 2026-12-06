# Key agility and attester: build plan

Status: draft for review. Design:
`2026-12-06-key-agility-and-attester-design-sketch.md`. Specs:
`docs/specs/browserid-ng-protocol-v2-patch.md` and sbo
`specs/proposals/typed-keys-and-attester.md`. Cutover steps:
`2026-12-06-cutover-operator-instructions.md`.

## Shape

All work happens on a long-lived `v2` branch in each repo. Main keeps
releasing the current protocol until cutover day. Nothing on `v2` deploys to
production before then.

Order is fixed by dependencies: browserid-ng, then sbo, then mingo,
browserid-pay and browserid-bsky. The attester has no dependency on the rest
and starts first.

## Stage 0. Spikes (about two days, before committing to the rest)

Each answers one question that could change the design.

1. **ML-DSA-44 end to end.** Sign a cert in Rust, verify it in Rust and in
   Node. Picks the Rust library. Node 25 here already has `ml-dsa-44` in
   `node:crypto`; the minimum Node version for the SDKs needs checking.
2. **RSA-PSS from the browser.** Sign in WebCrypto with a non-extractable
   3072-bit key, verify in Rust. Confirms the salt length and encoding match.
3. **A DNSSEC answer signed with algorithm 18.** Produce a signed TXT answer
   and a denial, and validate both with the vendored `dnssec-prover` after
   adding algorithm 18. Fixes the wire encoding of ML-DSA keys and signatures
   in DNSKEY and RRSIG against draft-westerbaan-dnssec-mldsa.
4. **Real sizes.** Build one real presentation and one attester proof and
   measure them against the 32 KiB bundle guidance and the 128 KiB header
   block.

### Stage 0 results (2026-12-06)

Code and numbers: `prototypes/v2-spikes/README.md`.

- **ML-DSA-44 works end to end.** RustCrypto `ml-dsa` and `fips204` agree
  with each other and with Node in both directions, and reproduce the DNSSEC
  draft's test vector. Proposed: `ml-dsa` in the product, `fips204` as a
  cross-check in tests. Neither crate's audit status has been checked.
- **RSA-PSS works.** A WebCrypto signature verifies in `ring`, which is
  already a dependency. Done with Node's WebCrypto; a real-browser run is
  still owed.
- **DNSSEC algorithm 18 works.** A 120-line patch to the vendored prover
  validates Cloudflare's live ML-DSA test zone and a self-made attester
  zone. It also fixes a prover loop on proofs that end in the root zone.
- **Denials are not covered.** The prover cannot return a proven
  non-existence. That is new code for stages 1 and 2.
- **Sizes match the estimates.** Presentation: 10,252 chars with RSA device
  keys, 18,966 with ML-DSA ones (1,836 today). Attester proof: 6,372 bytes.
  Worst-case sbo header block: about 47 KiB.
- **Still open:** the minimum Node version with ML-DSA for the SDKs.

## Stage 1. Attester (new service, in parallel with stage 2)

Lives in its own repo, `vthunder/browserid-attester` (`~/src/browserid-attester`):
a separate trust role with its own CI, deploy key and release cadence. The
zone signer for positive answers is in place.

The patched DNSSEC prover is `vthunder/dnssec-prover` (`~/src/dnssec-prover`),
a public fork consumed by revision. The attester uses it now;
`browserid-dnssec` (stage 2) and sbo (stage 3, replacing `vendor/dnssec-prover`)
switch to it on their `v2` branches.

- Signer: zone at the root name, algorithm 18, 7-day RRSIGs, NSEC denials.
- Checker: reads the record over TCP from several network locations.
- Change handling: key statements, the 72-hour denial, the 30-day memory,
  immediate denial on disappearance, the hold list.
- Notices: email to the remembered contact address.
- Public append-only log.
- DNS service over TCP and TLS.

Network locations: the two hosts we already run, as a configured list so
more can be added without code changes. Both are with one provider, so the
agreement check adds little until a third location elsewhere is added. This
is accepted for the testing period.

## Stage 2. browserid-ng

1. `browserid-core`: typed keys, key hashes and ids, the two algorithms,
   `kid`, verification by bound algorithm, key statements. Ed25519 removed.
2. `browserid-dnssec`: local chain validation in place of the AD flag, the
   bar, the attester anchor, `v=browserid2` parsing, proof assembly.
3. Broker: issuer keys with overlap, `keys` / `contact` / `key-statement` in
   the support document, tenant keys, the `/domains` page, session cookie
   and holder ids no longer derived from the signing key, FedCM route no
   longer generating keys per request.
4. Browser keystore and dialog: RSA keys, access key generated when the
   dialog opens.
5. Wallet, `sdk/agent`, `sdk/js`, `sdk/gate`, `sdk/mcp-auth`, the framework
   adapters, `sdk/python-mcp-auth`, `browserid-rp`, `browserid-agent`.
   Includes the signer interface that replaces the 32-byte seed hand-off.
6. Test vectors, conformance files, fuzz seeds, e2e.
7. Merge the spec patch into the protocol spec. Patch the registry,
   fallback-IdP and agent-provisioning specs.

## Stage 3. sbo

1. Typed keys and signatures in `sbo-core` crypto, shared with `sbo-wasm`.
   Remove the duplicate Ed25519 copy and the unused BLS code in `sbo-crypto`.
2. Wire version 0.6, the size bound, identity JWTs, key-file loaders.
3. `dnssec.v2` evidence, the attester and bar anchors, the latch, the
   amended freshness rule. Algorithm 18 in `dnssec-prover`.
4. `sbo-capture`, the daemon's evidence path, trust configuration.
5. Conformance vectors and fuzz seeds. Apply the proposal to the specs.

## Stage 4. mingo, browserid-pay, browserid-bsky

- **mingo:** dependency bumps, the own-code changes from the survey, new
  genesis tooling, fix `mingo-2mhq` (poster key stored per user).
- **browserid-pay:** dependency bumps, envelope and label changes, indexer
  scorecards on a typed key, sealed terms on ML-KEM-768, new genesis.
- **browserid-bsky:** dependency bumps, new issuer key.

## Stage 5. Rehearsal and cutover

1. Full local run: attester, broker, sbo daemon, mingo and browserid-pay on
   `v2`, with a test domain, through sign-in, a post, and a key rotation.
2. Publish the record format, attester address and keys, and the date.
3. Cutover day, in the order in the operator instructions: attester live,
   merge `v2` to main in each repo in dependency order, new DNS records,
   new genesis, verify production.
4. Publish new majors of the npm packages.

## Risks

- **ML-DSA library maturity** in Rust and in browsers. Browsers do not need
  ML-DSA for signing. Whether any browser code verifies issuer signatures
  needs checking; a first search found none.
- **The DNSSEC ML-DSA draft may change.** Only the attester zone uses it, and
  we control both ends, so we pin one draft revision.
- **npm consumers.** Published packages (`agent`, `gate`, `mcp-auth`,
  `verify`) break at cutover. Third parties need notice.
- **One big-bang release.** The rehearsal in stage 5 is the mitigation.
- **Attester is a new single point of failure.** If it is down for more than
  7 days, every sign-in fails.

## Not in this plan

- Moving our zones to RSA DNSSEC (on hold).
- A second attester or a k-of-n rule.
- Refining the 72-hour rule.
