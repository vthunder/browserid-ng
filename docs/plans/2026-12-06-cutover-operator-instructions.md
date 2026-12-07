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
4. Remove the old `key=` field when everything the old key signed has
   expired.

Skipping step 2 costs 72 hours of denial for the domain.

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
