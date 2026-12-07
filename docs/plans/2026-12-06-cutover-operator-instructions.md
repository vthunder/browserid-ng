# Cutover: operator instructions

Status: draft. Written against the design sketch
(`2026-12-06-key-agility-and-attester-design-sketch.md`). The software is
built on the `v2` branches and the attester is deployed (protocol spec,
Appendix B). There is still no command that prints an issuer's record: the
hash is computed from the key in the support document.

## What changes for an issuer

One DNS record and one document.

**Before:**

```
_browserid.<domain>  TXT  "v=browserid1; public-key-algorithm=Ed25519; public-key=<key>; host=<host>"
```

**After:**

```
_browserid.<domain>  TXT  "v=browserid2; key=sha256:<hash>; host=<host>"
```

- `<hash>` is the base64url SHA-256 of the issuer's typed public key
  (`mldsa44:<base64url>`).
- `host=` keeps its current value. Omit it if it was absent.
- The support document at `https://<host>/.well-known/browserid` gains
  `"keys": ["mldsa44:<base64url>"]` and, optionally, `"contact": "<email>"`.
  Use a contact address that is not at the issuer's own domain.

Nothing else in DNS changes. DNSSEC signing, DS records and the DNS host stay
as they are. A domain without DNSSEC can now be an issuer.

## Rules that bite

- **One record only.** Old verifiers treat two TXT records at the name as
  bogus. Replace the old record; do not add the new one beside it.
- **No overlap.** Old software cannot read the new record and new software
  ignores the old one. The domain is down for sign-in from the DNS change
  until the new software is live and the attester has signed the record.
- **A wildcard stops covering the host.** If `<domain>` has no address
  record of its own and resolves through a wildcard (`*.example.org`), adding
  `_browserid.<domain>` makes `<domain>` exist as a name with no address, and
  the wildcard no longer applies to it. Add an explicit address record for
  `<domain>` first. (Seen in the rehearsal with `id.dsp.fyi`.)
- **Everything issued before the change is void.** Device certs, access
  certs, warrants and status lists signed by the old key stop verifying.

## Steps for an issuer

1. One day ahead, lower the record's TTL to 60 seconds. (Today it is 1800 on
   our zones.)
2. At cutover, deploy the new IdP software with a newly generated key. Do not
   convert the old key.
3. Confirm the support document serves the new key:
   `curl -s https://<host>/.well-known/browserid` shows `keys`.
4. Replace the TXT record with the `v=browserid2` form.
5. Confirm the authoritative servers serve it:
   `dig +short TXT _browserid.<domain> @<authoritative server>`.
6. Confirm the attester has signed it:
   `dig +tcp -p 5300 @attester.browserid.me _browserid.<domain> TXT` returns
   the same record. `https://attester.browserid.me/domain/<domain>` shows
   what the attester decided and why.
7. Sign in once end to end.
8. Restore the TTL.

Order differs from a key rotation today, where DNS goes first to kill the old
key early. Here the old key dies with the old software, so the software goes
first and the outage is shorter.

## Our domains

| Domain | Today | At cutover | Who edits DNS |
|---|---|---|---|
| `browserid.me` | `host=browserid.me` | New broker key. Replace record. | Dan, Namecheap panel |
| `mingo.place` | `host=mingo.place` | New mingo IdP key. Replace record. | Dan, Namecheap panel |
| `bsky.browserid.me` | no `host=` | New bridge IdP key. Replace record. | Dan, Namecheap panel |
| `sandmill.org` | `host=idp.browserid.me` (hosted tenant) | The broker generates a new tenant key. Copy the record from the `/domains` page. | Dan, Namecheap panel |

There are no DNS API credentials on the dev box, so each edit is by hand.

## Hosted-IdP tenants

1. After the broker is upgraded, open `/domains`. Each domain shows a new
   record to publish.
2. Replace the `_browserid` TXT record with it. `host=idp.browserid.me` stays.
3. The page shows the domain as live once the attester has signed the record.

Tenants do nothing to DNSSEC. Tenant users sign in again afterwards.

## Later key rotation (no downtime)

1. Add the new key to the support document and its hash to the TXT record as
   a second `key=` field.
2. Publish a statement signed by the old key listing the new key set. The IdP
   software does this.
3. Start signing with the new key.
4. When everything the old key signed has expired, stop serving the old key
   (the statement then lists the new key alone), and only then remove its
   `key=` field from the TXT record.

Skipping step 2 costs 72 hours of denial for the domain.

After each DNS change, wait for the attester's hourly recheck and read
`https://attester.browserid.me/domain/<domain>`: `answer` must be `signed`
with the new key set and no `pending`. Do not go on to the next step before
that. A change the attester does not accept at once is a denial: the domain
has no issuer until it is resolved.

Rehearsed on `id.dsp.fyi`, 2026-12-07 (steps 1 to 3, and the first half of
4). It found an attester bug, since fixed: a record first signed while the
support document was unreachable could never be rotated by statement.

## Genesis: rehearse on a local chain first

Before submitting a genesis to Avail, run it through a daemon on an sbo
local chain (sbo `docs/local-chain.md`). On 2026-12-07 this caught, before
cutover:

- browserid-pay and mingo built a genesis the daemon refuses (root policy
  last; sys writes with no owner). Fixed in both.
- The daemon refused its own evidence refresh, so no email-rooted write could
  land on a fresh repository. Fixed in sbo by giving the daemon an identity
  (`sbo-5exx` there): it signs with a node key and writes under a name.
- The checkpoint authority could not write on a domain-certified repository.
  Fixed the same way (`sbo-bu4o`).
- The name-claim grant in both root policies matched nothing. Fixed.

At cutover the sbo daemon needs a node key as well as the checkpoint key:
`mingo genesis` writes `node-key.json` and names it `sys-node`; set
`SBO_NODE_KEY` on the `sbo-daemon` app beside `SBO_CHECKPOINT_KEY` (mingo
`deploy/GENESIS.md`, Machine names). On the pay ledger the same key claims
its own name the first time it is needed.

## Relying parties, users, agents

- **Relying parties on hosted `/verify`:** nothing.
- **Relying parties verifying locally:** upgrade the verifier library before
  cutover day. It carries the attester key.
- **Users:** sign in again on each device.
- **Agents:** re-provision. Stored device certs and warrants are void.

## To publish before cutover

- The record format above.
- The attester's key, DNS address and log address.
- The cutover date and expected length of the outage.

## mingo rehearsal (2026-12-07): what it found

Run on temporary apps: `mingo-v2.dsp.fyi` (IdP and web app), `da-v2.dsp.fyi`
(sbo daemon on a local chain), broker `id.dsp.fyi`. A browser signed in,
let mingo post for it, joined a community and posted, as an email identity
and as a new handle; both confirmed on chain. The node refreshed
`/sys/dnssec/id.dsp.fyi` as `sys-node@<domain>` and checkpoints were written
as `sys-checkpointer@<domain>`. Script: `scripts/v2-rehearsal/mingo-post.mjs`.

To do before or at cutover:

- **The daemon is rate limits only.** Production runs an sbo revision from
  before the audit's submit gate. That gate (allowlisted origin or bearer
  token) would have stopped every write at cutover, and it shut out agents;
  Dan revised the decision on 2026-12-07 (sbo decisions, Q15). The v2
  daemon admits any caller and limits per source. mingo's daemon config
  sets `[http] forwarded_for = true` so the limit counts the caller and not
  dokku's nginx. Nothing to set by hand. Note: mingo's poster submits from
  one address, so everyone posting through it shares one submit budget
  (60 a minute by default; `spends_per_minute`).
- **`SBO_NODE_KEY`** on `sbo-daemon`, from the genesis's `node-key.json`.
- **The first check of a new domain** by the attester starts when someone
  asks it over DNS (`dig +tcp -p 5300 @attester.browserid.me
  _browserid.<domain> TXT`), not from its status page.
- **The operator's `~/.sbo` keyring** holds Ed25519 keys; the v2 CLIs cannot
  open it. Move it aside and make new keys before building a genesis.
- **Deploying a moving tag** (`:v2`) with `git:from-image` is a no-op when
  the tag string is unchanged. Deploy by digest or by a sha tag.
- mingo's `live-test` and `seed` commands are stale (they call an endpoint
  the IdP no longer has, and sign as a bare key). Not used in the rehearsal.

## Production runbook (written 2026-12-07 after rehearsing against production state)

Rehearsed first: the v2 broker on a copy of the production database (new
sign-up works; the v1 tenant key is replaced at startup); a genesis through
TurboDA to Avail and a v2 daemon syncing it from there (196 KB accepted);
pay's policy layer and `/sys/contribution` on that chain.

Back up every app's `/data` before its step. Stage a setting with
`dokku config:set --no-restart` only minutes before the deploy that reads
it: an app that restarts on v1 code with v2 settings breaks early.

**1. browserid-ng** (broker, www, wallet, MCP demos; publishes the SDKs)
- `id`: `BROKER_KEY_FILE=/data/broker-key-v2.json` (v2 refuses the v1 file;
  a new key is generated at the new path).
- `mcp-demo`: unset `BROWSERID_CREDENTIAL` (a v1 credential; the lane works
  without one).
- `browserid-wallet`: delete the rows of `agents` and `grants` (v1
  credentials); accounts stay.
- Merge `v2` to `main`, push, watch the release.
- DNS (Dan): `_browserid.browserid.me` from `/.well-known/browserid`;
  `_browserid.sandmill.org` from `/domains` (the tenant key is new).
- Ask the attester once per domain; sign in end to end.

**2. mingo** (IdP + web app, and the daemon)
- `mingo`: new `MINGO_IDP_SECRET` and `MINGO_POSTER_SECRET` (32 random
  bytes, base64url, no padding). The v1 values would be accepted silently as
  ML-DSA seeds. Delete the rows of `poster_warrants`.
- `sbo-daemon`: unset `SBO_ATTEST_KEY`, `SBO_CHECKPOINT_KEY` and
  `SBO_TURBO_DA_API_KEY_530`. With no `SBO_GENESIS_BLOCK` the new image
  wipes v1 state and follows nothing.
- Merge, push, watch. DNS (Dan): `_browserid.mingo.place` (keep
  `host=mingo.place`); attester.
- Genesis, in an isolated `HOME` (the operator's `~/.sbo` keyring is v1):
  new sys key; `sbo domain evidence mingo.place` and take the body of the
  wire as the evidence file; `mingo genesis --domain mingo.place --broker
  browserid.me --key sys --domain-key-file <IdP seed as hex> --dnssec-evidence
  … --attester-key <reference key> --out …`; `sbo debug da submit --file
  genesis.wire --turbo`; `sbo debug da status <id>` gives the block; the
  genesis hash is the sha256 of the wire.
- `sbo-daemon`: set `SBO_GENESIS_BLOCK`, `SBO_GENESIS_HASH`, `SBO_NODE_KEY`,
  `SBO_CHECKPOINT_KEY` (the hex inside the two key files). Check
  `/data/repos.json` and the log for the genesis being accepted.
- Back up the sys key; record the identity in mingo `deploy/GENESIS.md`;
  DNS (Dan): `_sbo.mingo.place`.

**3. browserid-pay** (after the mingo genesis)
- `mingo add-policy-layer` with `dsp-genesis policy-layer`, then
  `dsp-genesis contribution-update`, both signed by the new sys key.
- `pay`, `judge`: delete `/data/custodian-credential.json` and
  `/data/judge-credential.json` (v1; the services start "healthy" and never
  write otherwise). What happens to `custodian.db` and `cases.db` is Dan's
  decision.
- Merge, push, watch. Dan approves each service once at its `/api/setup`.

**4. browserid-bsky**
- `bsky-bridge`: new `IDP_SECRET` (bare base64url seed, no prefix).
- Final `agent-cli` version and the agent dependency; merge, push, watch.
- DNS (Dan): `_browserid.bsky.browserid.me` from the boot log; attester.

**5. sbo**: merge `v2` to `main` (no deploy).

Afterwards: remove the rehearsal apps and records, tidy the `-rc.1`
dependency ranges, re-provision agents.
