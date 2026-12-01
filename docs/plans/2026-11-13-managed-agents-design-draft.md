# Managed agents: a manager passes an owner's grant on to agents

**Date:** 2026-11-13 · **Status:** design draft, from conversation. Nothing
is built. Lives here because browserid-ng is frozen; moves to
`browserid-ng/docs/plans/` afterwards.
**Repos touched later:** browserid-ng (spec, core, verifier, registrar,
broker account page, agent SDK), sbo (write authorization), browserid-pay
(custodian, agreements tools).

## Why

Dulybound wants to own the experience of connecting agents and setting their
limits: one screen, editable limits, over-limit requests as notifications,
pause in place. Today every permission is a card at the owner's wallet, so
none of that is possible.

The mingo-poster pattern (owner grants a service once, the service acts)
covers a service acting itself. Here a third party acts: an autonomous agent
with its own key. That needs what the spec has so far left out: a grantee
passing a narrowed grant on.

The spec's position today (§6.5): "records MUST NOT confer the authority to
mint further records. (General delegation chains are deliberately out of
scope.)" The reason on record is scope, not safety
(`docs/plans/2026-08-13-connection-warrants-design.md:343`), and
`docs/warrant-use-cases.md` lists grantee-side attenuation as future work
(bean `browserid-ng-0ijs`). This draft is that work, for one concrete case.

## Goals

- An owner approves a **manager** once. After that the manager connects
  agents and sets their limits with no further card at the owner's wallet.
- The agent acts with **its own key and identity**. The manager cannot act as
  an agent whose identity it did not issue.
- Anyone can verify an agent's authority from signatures, back to the owner.
- The owner's **registry lists every managed agent** and can cut each one
  off. This is guaranteed by verification, not best effort.
- The registry does **not** hold or show the agents' limits. It links to the
  manager for those.

## Not goals

- Chains deeper than owner → manager → agent, for now. The format below
  allows them; the first version accepts depth one only.
- General attenuation by any holder (the orchestrator → subagent case in
  `0ijs`). This may generalize to it later; it does not try to now.
- Showing or editing limits at the registry.
- Spam control. A registry MAY refuse a registration (as it may refuse any
  request) and may want its own limits; the protocol defines none.

## Parties

| party | role | example |
|---|---|---|
| Owner | grantor; the attributed identity | `dan@example.com`, or a handle |
| Manager | grantee of the owner's grant; issues agent records | `manager@dulybound.org` |
| Agent | acts, with its own device and access certs | `handle+buyer@users.dulybound.org` |
| Registry | the owner's; lists and revokes | browserid.me |
| Resource | verifies; enforces stateful limits | custodian, record |

## Objects

### 1. The manager grant (existing format)

An ordinary `browserid-warrant-v2` from owner to manager, holder-bound to the
manager's holder, one per audience, signed at the owner's wallet. It differs
from today's delegated grants in one way: it is marked as passable.

**The marker:** a reserved scope entry in the record, `manage:agents`. Its
presence means the record's other scope entries may be passed on to
registered agents, narrowed or equal. Precedent for a namespace the protocol
itself interprets: `sign:`.

It carries one parameter, `depth`: how many further times the grant may be
passed on. Stricter is smaller. The first version defines and accepts only
`depth: 1` (the default), and a verifier rejects anything else.

**It stays an ordinary grant.** The manager can also present it and act for
the owner itself. A separate record type that could only be passed on was
considered and dropped: the manager could connect an agent of its own and
act through that, so the restriction would be for show.

The consent card gets one wallet-owned label for the marker, for example
"May connect agents for you and set their limits. You can see and cut off
each agent here." The card shows no amounts.

Several audiences (custodian, record) go on one card, as the request format
already allows (1–8 grants, all or nothing).

### 2. The registration (new, signed by the registry)

`browserid-agent-registration-v1`:

| claim | meaning |
|---|---|
| `iss` | the registry host |
| `grantor` | the owner |
| `manager` | who passed the grant on: the grantee of the link above |
| `grantee` | the agent identity, exact |
| `status` | `{uri, idx}`: this agent's revocation bit |
| `iat` | when registered |

Signed with the key that signs the registry's status list (the host's
`_browserid` key). `status.uri` MUST equal the manager grant's `status.uri`,
so the agent's bit is on the list verifiers already fetch.

One registration per (owner, manager, agent). It is valid under any of that
owner's grants to that manager, so one bit cuts the agent off at every
audience.

### 3. The agent record (new, signed by the manager)

`browserid-agent-record-v1`:

| claim | meaning |
|---|---|
| `iat`, `exp` | short. Reference: one hour |
| `grantor` | the owner. MUST equal the parent's `grantor` |
| `manager` | MUST equal the parent's `grantee` |
| `grantee` | the agent identity, exact. MUST equal the registration's |
| `binding` | exactly one `holder` entry |
| `audience` | MUST equal the parent's |
| `scopes` | see below |
| `parent` | hash of the manager grant it derives from |
| `status` | MUST equal the registration's |

Signed by the manager's config cert (`purpose: authorization`, authoritative
for the manager identity).

**Scopes may only narrow.** Each entry's scope string MUST appear in the
parent. A parameter on the parent entry MUST be present and equal or
stricter, by the family's stricter-wins order. The child MAY add parameters
(a cap, a rating floor) the parent lacks. `manage:agents` may appear only
with a `depth` one lower than the parent's. At `depth: 1` in the parent it
MUST NOT appear, so in the first version an agent cannot pass anything on.

Short life replaces a manager-run status list. The manager reissues; a
changed limit reaches third-party verifiers within one record lifetime, and
the manager's own resources read its live table.

## Presentation

Seven objects where today there are four:

```
access_cert ~ assertion ~ agent_record ~ manager_config_cert
            ~ registration ~ manager_grant ~ owner_config_cert
```

### Read by type, not by count

The bundle stays a tilde-separated list, but the rule for reading it changes
from "exactly four, by position" to an ordered rule over each object's
declared type:

```
presentation = actor  link*  root
actor        = access_cert ~ assertion
link         = agent_record ~ config_cert ~ registration
root         = warrant ~ config_cert
```

Links run from the actor outward. Each record's signer is the grantee of the
next one out; the root's signer is the owner.

- **One format.** Today's four objects are the case with no links. An
  updated verifier accepts both by construction. An old one rejects anything
  longer, which is the fail-closed behaviour wanted.
- **Deeper chains need no format change.** More links, same rule. What
  limits depth is the `depth` parameter and a verifier constant, both one in
  the first version.
- **No container.** A structured envelope was considered. It would create a
  real two-format period, its labels would duplicate each object's own type,
  and wrapping adds about a third to the size. Revisit if the bundle must
  carry things that are not signed objects (DNS proofs, status snapshots).
- **Other optional objects** (the host cert, §4.4) enter the same way, as a
  typed element at a defined place.

About fifteen source files across the five repos split on the tilde today,
plus tests. Most are in the SDKs and the core library.

### Verification, as a delta to §6.1

1. Parse by the rule above. Reject any other sequence, any unknown type, and
   more links than the verifier's limit (one).
2. Resolve each issuer by DNSSEC: the agent's, each signer's, the owner's.
   Each MUST be authoritative for its own identity.
3. Verify the root as today, except that with links present the join is to
   the outermost link's signer: `grantee` equals that config cert's identity
   and the holder matcher covers its holder. It MUST then carry
   `manage:agents`.
4. For each link, outermost first: verify the agent record under its config
   cert. Check `parent`, `grantor`, `manager`, `audience`, and the narrowing
   rule against the record above it.
5. For each link: verify the registration under the registry host's key.
   Check `grantor`, `manager`, `grantee` and `status` against the agent
   record, and `status.uri` against the root.
6. Join the actor to the innermost record: `grantee == access_cert.identity`,
   holder covered, audience equal to the resource.
7. Status, all fail-closed: the access cert, every config cert, the root's
   bit, each registration's bit. The last two kinds are on one list.
8. Return the owner as the attributed identity, the agent as actor, the
   path between them, and the innermost record's scope entries verbatim.

An agent record without a valid registration never verifies. That is what
makes the registry's list complete.

### Size

Roughly 3.5 KB at depth one, and about 1.5 KB more per further link. On the
record this is stored with every write. Most of the chain is stable for
hours, so a write could reference it by hash. Parked.

## Registry

**Register.** The manager calls the owner's registry with a request signed by
its config key, naming the manager grant and the agent identity. The registry
checks that the grant is live, carries `manage:agents`, and names this
manager; allocates a bit; returns the registration. It MAY refuse.

**Show.** On the account page the manager is one row with its own treatment.
Its agents are listed under it: verified identity, date connected, cut off,
and a link to manage limits at the manager.

**The link** is the one thing the manager supplies. The registry accepts it
only on the manager identity's own domain.

**Revoke.** Setting an agent's bit stops that agent under that manager.
Setting the grant's bit stops the manager and every agent under it.

**Notify (suggested).** The registry can tell the owner when a manager
registers a new agent. This is the cheap check on a compromised manager.

## Agent identity

The agent always starts with its own key. Two ways it gets a name:

- **Issued by the manager.** The manager runs an identity provider
  (`users.dulybound.org`). The device-grant approval page (§7.4) is the
  manager's connect screen. No page at the owner's wallet.
- **Brought along.** The agent already has a device cert from another
  provider. It signs the connect request with its device key and attaches the
  cert, as requests to the registry are signed today. The manager verifies
  the cert under the issuer's DNSSEC key and checks its status. No warrant is
  needed to ask.

Both end the same way: the manager registers the identity and issues agent
records naming it.

A matching code shown by the agent and on the connect screen stops a
stranger's agent being connected by a link.

## End to end

**New owner, new agent**

1. Agent generates a key and asks the manager to connect, with a label and
   the limits it wants. It gets a link and a code.
2. Owner opens the link, signs in, and approves the manager grant at their
   wallet. Once.
3. Owner sets limits on the manager's connect screen and allows.
4. Manager issues the agent's device cert (if it names the agent), registers
   the agent, signs agent records. The agent collects them with the manager
   grant.
5. Agent acts, presenting seven objects.

**Returning owner:** steps 1, 3, 4, 5. No page at the wallet.

**Over a limit:** the manager's resource refuses, the manager asks the owner
its own way, and issues a wider record if the owner agrees.

## Direct and managed grants on one agent

An agent can hold grants signed directly by its owner and records from a
manager. With different audiences they never meet.

With the same audience the agent chooses which to present, so it has the
union: two caps are counted separately and add up, and a pause at the
manager does not reach the direct grant. The owner authorized both, so this
is not a hole in the protocol. It does break what the manager tells the
owner.

- **The resource decides.** A manager's own resources MAY accept managed
  authority only. Dulybound's will.
- **The wallet warns.** The registry holds the manager grant, so it knows
  which audiences are managed. A direct request for one gets a line on the
  card saying where its limits are managed.
- **The agent wallet** keeps one grant per audience today, and a new one
  replaces the old. It must key on audience and source.

## Consequences for resources

- **Count against the agent, not the record.** The custodian keys spending
  caps on a warrant today. Agent records are reissued hourly, so counters
  must key on the registration (owner, manager, agent, scope), or every
  reissue resets the budget.
- **The record (SBO)** needs the same seven-object verification in its write
  authorization, with attribution to the owner unchanged.
- **Agreements tools** stop filing warrant requests and printing "APPROVAL
  NEEDED". They ask the manager and wait.

## Security notes

- **A compromised manager** can register agents and issue records up to the
  manager grant's scopes, which carry no amounts. Bounds: the registry lists
  and can notify; the owner can cut off; the money available at the payment
  layer; and, on the manager's side, owner-signed limit changes written to a
  public log (Dulybound's concern, outside this protocol).
- **The manager can act as an agent it issued**, since it runs that
  identity's provider. It cannot act as an agent that brought its identity.
- **The registry learns** which agents an owner has at which manager. It
  learns no limits.
- **Old verifiers** reject a seven-object bundle and an unknown `typ`, so
  nothing degrades silently.

## Spec and code to touch

- **Protocol spec:** §5 (two new objects, the marker), §6.1 (bundle shape and
  algorithm), §6.3 (status authorities), §6.5 (replace the "MUST NOT confer"
  sentence with the depth-one rule), §6.6 (invariants), §7.4 and §7.5 (flows).
- **registry-api-v1:** register, list, revoke.
- **request-kinds:** label for `manage:agents`.
- **Code:** browserid-core and the verifier; registrar and account page;
  agent SDK (collect and present the chain; provision against a manager);
  sbo-core authorization; custodian; agreements tools.

## Open questions

1. **Sign-in and the manager grant in one trip.** Merged provisioning is the
   precedent. Settle with a prototype. If it works there may be no moment to
   show a lead-in page first; the page is designed either way.
2. **What deeper chains would still need.** A signing key for the agent in
   the middle (agents hold sign-in keys only today), and how the registry
   shows a path. Not needed now.

## Decided

- The marker is a reserved scope, `manage:agents`, on an ordinary grant.
- The bundle is read by type in order; no new container.
- Depth one only, with the format ready for more.
- Overlap of direct and managed grants is allowed by the protocol; the
  resource decides and the wallet warns.
- No spam mechanism. A registry may refuse.
- An agent acting as the owner's own address cannot be a managed agent. It
  needs a name of its own.
- Agent record lifetime follows the existing default for short-lived certs,
  not a new number. (The one hour above stands in for that.)
- The agent wallet already holds many identities, so one from a manager sits
  beside one from browserid.me.
- Agents that cannot hold a key use the hosted wallet, with the same changes
  the local wallet gets (hold managed records, present the chain). The
  manager does not run a key-holding connector of its own.
- A pseudonymous owner connecting an agent whose address identifies them
  gets a warning at connect. Nothing more.
- **The owner's handle is an identity the manager issues**
  (`handle@users.dulybound.org`, backed privately by the person's own
  address, as mingo does). The owner signs the manager grant as the handle,
  so the public record never carries their address.
- One registration per (owner, manager, agent).
- Size is not a concern for now; correctness and features come first.
  Compress or reference by hash later if needed.

## Later, on the manager's side

Not part of this protocol change. The owner confirms a new agent, a raised
limit or an over-limit deal with a signature from their own device, and the
manager publishes those signatures on the public record. Spending that no
such signature covers is then evidence against the manager. Build when real
money arrives.
