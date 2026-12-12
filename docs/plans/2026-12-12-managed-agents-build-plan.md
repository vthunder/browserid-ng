# Managed agents: build plan

**Date:** 2026-12-12 · **Status:** in progress
**Design:** `2026-11-13-managed-agents-design-draft.md`. This plan fixes what
the first build does, where the draft left a choice or the code disagreed,
and the order. Bean `browserid-ng-kw2g`.

## The first build, as flows

**Granting a manager.** The manager files an ordinary foreign-grantee
request (as mingo's poster does). The wallet signs one warrant per
audience, grantor the person, grantee the manager. A warrant that may be
passed on carries the bare scope `manage:agents` beside its other scopes.

**Connecting an agent.**

1. Manager → the person's registry: `POST /api/v1/agents/register`,
   signed with the manager's authentication cert, naming the manager grant
   and the agent identity.
2. The registry checks the grant is live, carries `manage:agents`, and
   names this manager; allocates a status bit; returns a signed
   **registration**.
3. The manager signs an **agent record** per audience with its config key.
4. The agent holds, per audience: agent record, the manager's config cert,
   the registration, the manager grant, the person's config cert.

**Acting.** The agent presents seven objects:

```
access_cert ~ assertion ~ agent_record ~ manager_config_cert
            ~ registration ~ manager_grant ~ owner_config_cert
```

The verifier reads them by type, in order, and returns the person as
grantor, the agent as the acting identity, and the manager.

**Cutting off.** The person revokes one agent (its bit) or the manager
grant (every agent under it) on the account page. The manager may retire a
registration it made.

## Decisions for this build

Where the draft offered a choice, or the code made one way simpler:

- **`manage:agents` is a bare scope; depth is one and implicit.** No
  `depth` parameter yet. An agent record must not carry the marker.
- **An agent record has a warrant's shape.** Same claims as a warrant, with
  `typ: browserid-agent-record-v1`, plus `manager` and `parent` (the hash of
  the manager grant). So the existing scope, holder and constraint checks
  apply unchanged. Its life is short (the access-cert default).
- **Narrowing** uses the existing stricter-wins order: every scope in the
  record appears in the parent; a parameter on the parent is present and
  at least as strict.
- **No `as:` in a manager grant.** An agent's write is authored by the
  agent, with the person as its grantor. That is what the paymaster and the
  indexer read. A manager grant carrying `as:` is refused at registration.
- **The registration is signed by whatever signs the status list at its
  `status.uri`,** and verified with the same keys as that list. This holds
  for hosted tenants too.
- **Register and retire are signed with the manager's authentication cert,**
  the existing device-signed lane. No new lane.
- **One registration per (person, manager, agent),** keyed on those three
  only, so it outlives a re-issued grant.
- **The record recognises `manage` as a scope that constrains nothing,** so
  a manager may still present its own grant there.
- **Not in this build:** objects sent by hash (a seven-object bundle fits
  the record's header limit), agents that bring an identity from elsewhere,
  chains deeper than one.
- **In the first release but after the first slice:** telling the person
  when a manager registers an agent.

## Stages

Each stage leaves every existing test passing; a four-object bundle keeps
verifying exactly as before.

| # | Stage | Where | Needs |
|---|---|---|---|
| 0 | Spec text: §5 (two objects, the marker), §6.1 (reading by type, the algorithm), §6.3, §6.5, §6.6; registry-api; the wallet's label | `docs/specs/` | |
| 1 | Core: the two objects, the typed parser, chain verification, narrowing, test vectors | `browserid-core` | |
| 2 | Verifier, rp, hosted `/verify`: extra issuers, the registration's key, every status bit, `actor` and `manager` in results | `browserid-verifier`, `browserid-rp`, broker `routes/device.rs` | 1 |
| 3 | Registry: register, retire, list, revoke; the store | `browserid-registrar`, broker store | 1 |
| 4 | Account page: a manager's row with its agents; the label | broker `static/` | 3 |
| 5 | Holders: an agent holds and presents a chain; a manager helper signs records and calls register | `sdk/agent`, `browserid-agent` | 1 |
| 6 | The record: verify the chain in write authorization, with proofs for every issuer and the registry | sbo `sbo-core`, `sbo-daemon` | 1, a pushed browserid-ng |
| 7 | browserid-pay: move to the new core; fix the two readers that take the third bundle element as the warrant; the relay | browserid-pay | 5, 6 |
| 8 | Tell the person when an agent is registered | registrar, email | 3 |

After stage 1, stages 2, 3, 5 and 6 touch different files and run side by
side.

**First end-to-end proof:** stages 1, 3, 5, 6 and a test in which a manager
is granted, registers one agent, signs its record, and the agent's write
lands on a record with the person as grantor; then the person revokes the
agent and the next write is refused.

## Later

Objects by hash; brought-along identities; the `depth` parameter and deeper
chains; the wallet's warning when a direct request overlaps a managed
audience.
