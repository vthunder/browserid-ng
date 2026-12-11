# Managed agents: a manager passes an owner's grant on to agents

**Date:** 2026-11-13 · **Status:** design draft, from conversation. Nothing
is built.
**Updated 2026-12-10**, after protocol v2 and a pass over the Dulybound
dashboard design: the handle is chosen before the grant is signed (two
trips for a new person, corrected 2026-12-12), the
bundle carries hashes for objects the verifier already has, and the one-trip
question is narrowed to a prototype.
**Repos touched later:** browserid-ng (spec, core, verifier, registrar,
broker account page, agent SDK), sbo (write authorization), browserid-pay
(paymaster, agreements tools).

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
| Resource | verifies; enforces stateful limits | paymaster, record |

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

Several audiences (the record and the message relay, for a marketplace) go
on one card, as the request format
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

### Size, and objects by hash

Since protocol v2 every signature is ML-DSA-44: 2,420 bytes, and 1,312 for
each public key a cert carries. Seven objects come to about 30 KB encoded,
and today's four to about 16 KB. On the record that is stored with every
write. Only the assertion changes per use; the rest is stable for hours to
months. So any element except the assertion may be sent as a hash.

- **Form.** An element of the bundle is either the object or
  `sha256:<base64url>` of the object's exact encoded bytes (the key-hash
  form, §2). The assertion is always the object. Reading by type is
  unchanged: a hash stands for the object it names, at the same place.
- **Resolution, over HTTP.** The verifier keeps objects it has verified,
  keyed by hash, until they expire. A bundle naming a hash it does not hold
  is refused with `unknown_object` and the list of missing hashes; the
  holder sends again with those in full. A verifier MAY hold nothing and
  always answer so.
- **Resolution, on the record.** A hash resolves only to an object already
  on the record, at a content-addressed path, earlier in log order. The
  holder writes each object once (the manager can write the stable four when
  it connects the agent) and every later write names them. Verification
  stays a function of the log alone.
- **What is cached is the object, never the verdict.** Signatures need not
  be checked twice, but expiry, status and every join between objects are
  checked on each presentation as if all had been sent.
- **Old verifiers** fail to parse a hash as a signed object and reject the
  bundle, as they do an unknown type.

This is not specific to managed agents: a four-object bundle shrinks the
same way. With every stable object by hash a presentation is about 4 KB at
any depth.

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

**Notify.** The registry tells the owner when a manager registers a new
agent. This is the cheap check on a compromised manager, so it is part of
the first build, not a later option.

**Retire.** The manager may retire a registration it made (the owner removed
the agent at the manager), so the registry's list does not keep dead agents.
Retiring sets the bit; it cannot be undone.

**Registrations outlive a grant.** Revoking the manager grant stops every
agent under it but keeps their registrations. A later grant to the same
manager makes them valid again, with no new registration. This is what lets
a manager say an owner's limits come back as they left them.

**A stable address for the manager's row,** so the manager can link the
owner straight to where the grant is withdrawn.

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
2. Owner opens the link and **signs in** with their own address: the first
   trip to the wallet, with nothing to allow. Only now does the manager
   know whether this person has an account and a handle.
3. If they have no handle, the owner **chooses one** at the manager. The
   manager's identity provider binds it to the signed-in address.
4. Second trip to the wallet: the handle's certs are issued to the wallet
   and it shows the manager grant and the paymaster grant, signed as the
   handle. Once.
5. Owner sets limits on the manager's connect screen and allows.
6. Manager issues the agent's device cert (if it names the agent), registers
   the agent, signs agent records. The agent collects them with the manager
   grant.
7. Agent acts, presenting seven objects.

Two trips, not one (corrected 2026-12-12, from the design pass). The grant
is signed as the handle, so the handle must exist first; and the manager
cannot ask for a handle before sign-in, because it does not yet know
whether the person already has one. An earlier version had the handle
chosen first and held for the browser, which would have asked every
returning person on a new browser to choose again. An owner who declines
the grant keeps the handle and has no manager grant.

**Returning owner, signed in:** steps 1, 5, 6, 7. No page at the wallet.
**Returning owner, not signed in:** the sign-in trip, then the same.
**Has a handle, has not granted:** steps 1, 2, 4 onward.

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

- **Count against the agent, not the record.** Wherever a limit does ride
  in an agent record, counters must key on the registration (owner,
  manager, agent, scope): agent records are reissued hourly, and a counter
  keyed on the record would reset with each one. In the design below no
  money limit rides in an agent record, so this is a rule for other
  families.
- **The record (SBO)** needs the same seven-object verification in its write
  authorization, with attribution to the owner unchanged.
- **Agreements tools** stop filing warrant requests and printing "APPROVAL
  NEEDED". They ask the manager and wait.

## Who enforces limits, and what goes on the record (2026-12-11)

Revised with Dan. An earlier version of this section (2026-12-10) carried
the limits in the record-audience agent record and had the paymaster enforce them as a reader of the log, which needed a third enforcer
role in §5, a cut-off entry for lowered limits and an `exceptions`
parameter. All of that is dropped. It had a service enforcing a grant never addressed to
it, and no clear line of consent from the person to the party moving money.

The rule instead: **whoever moves a person's money has a direct
relationship with that person, and enforces limits from it.** Nobody has
money at a paymaster they have never met, so "a paymaster named later" was
never a real case.

Terms (2026-12-11): the party that holds payment methods and committed
money is the **paymaster** (browserid-pay called it the custodian until
that date), and the product's screens use the same word. The card network
or processor behind it is the **card processor**.

- **Limits are the manager's own account state.** Per-agent limits, one-off
  approvals and pauses take effect at once and are not written to the
  record or carried in any grant. The agent asks to commit by calling its
  manager directly, signed in as itself; the manager already knows whose
  agent it is. A one-off approval does not count against the period's
  budget, though the manager's data can express either.
- **The paymaster is an ordinary audience, and the grantee is the
  manager, not the agent.** The person grants the manager, at the
  paymaster, permission to set up their account and commit money for
  their deals. This is a plain warrant, not `manage:agents`, and it carries
  an overall ceiling by default, which the paymaster enforces as the
  audience and the manager cannot exceed. The manager proposes the ceiling
  on its connect screen ($100 a month to start; to be revised and later
  fitted to the person) and the wallet's approval shows it. The agent never presents to the paymaster
  and the paymaster never sees a per-agent limit.
- **Grants for the common paymasters ride on the first approval,** beside
  the record and relay grants (one paymaster at first). The manager's
  settings screen detects a paymaster the person has no grant for and asks
  for that one grant then.
- **Setup needs no sign-in at the paymaster.** The manager presents the
  grant and gets a one-time setup link bound to the grant's signer, shown
  in a frame on its settings screen; the person enters a card or payout
  details there. The paymaster allows framing only by marketplaces it
  lists. The card processor's or a bank's own window may still open.
- **The paymaster trusts the manager only partly.** At commit the manager
  sends the grant, the agreement's id and the opened terms. The paymaster
  reads the proposal and acceptance from the record itself and checks: the
  proposal names its identity; the paying agent's chain ends at the grant's
  signer; the opened terms match the commitment both agents signed; the
  total is under the ceiling. After that it pays, splits or refunds only
  from record entries (the payer's acknowledgement, or a ruling from the
  adjudicator the proposal names). An agreement names its paymaster by
  identity (an email); its site is found from its listing on the record
  and confirmed by the site (revised 2026-12-11).
- The paymaster refuses to commit a deal whose payee has no payout
  account with it, so money is never held for someone who cannot be paid.
- The first version may run manager and paymaster as one deployment; the
  call between them is this interface from the start. browserid-pay's
  earlier mode, where an agent presents its own grant to the paymaster,
  is removed for now; only the manager-presents model is in scope.

What the grants in this design are for is narrower: they say who speaks for
whom where others must check it. So the manager grant is two audiences, the
record and the relay, and the agent records carry only what those two
enforce (where the agent may write, whom it may message).

On the record: the agreement (proposal, acceptance), delivery,
acknowledgement, dispute, ruling, and the paymaster's own statements
(committed, paid, refunded). The adjudicator still acts from the dispute
entry and the paymaster settles from the ruling entry; neither takes a
presentation for those.

Still wanted from the protocol: objects cited by hash must be resolvable
from the record by any reader (the adjudicator checks chains too). The
record indexes each chain object by hash the first time it arrives in full
and serves it by hash.

The browserid-pay side is bean `browserid-pay-xamg`, with the per-writer
paths in `browserid-pay-ntd0`.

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
  sbo-core authorization; paymaster; agreements tools.

## Open questions

1. **Sign-in and the manager grant in one trip.** Closed 2026-12-12: it is
   two trips for a new person (see End to end), so the grants ride in an
   ordinary request signed as the handle, after sign-in. What follows is
   kept for the record. The pieces exist. Merged
   provisioning already takes a grantor pin and a foreign grantee with its
   own holder (`grantee`, `grantee_holder`: how mingo's poster is granted),
   the `provision` request kind takes the identity that must sign and drives
   it through its issuer, and a derived identity's issuer signs the parent in
   during that hop (§7.1). So the manager files one request naming the
   handle as grantor and itself as grantee, and the page hands the wallet
   its code. What is not known, and needs a prototype on staging:
   - whether a handle that is new to the wallet goes through in one pass of
     the dialog. Mingo's path for this has a full-page redirect fallback and
     was not re-tested after the dialog became a pure wallet;
   - what the wallet shows for a request whose identity stage issues
     nothing to the requester (the manager brings its own identity and
     wants only the grants);
   - how the manager's own site learns the sign-in. Its identity provider
     saw it; the site and the provider are one party, so this is the
     manager's plumbing, but it replaces a separate `login` request.
   Dan ran mingo end to end on 2026-12-10 (new sign-in, a new handle, a new
   address) and it works, so the first point is settled. Still to try: the
   grants riding in that same request.
   A filed `warrant` request is not a way round this: from a holder the
   account has never met it renders deny-only (`unknown_agent`).
2. **What deeper chains would still need.** A signing key for the agent in
   the middle (agents hold sign-in keys only today), and how the registry
   shows a path. Not needed now.

3. **Bootstrap.** Decided 2026-12-10: the first version supports only agents
   that can install a local tool (coding agents with an MCP server). The
   manager's tools carry the wallet, so there is one install and the key
   stays on the owner's machine. Hosted chats, which would need the hosted
   wallet as a second connector, are out of scope for now.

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
  so the public record never carries their address. The handle is therefore
  chosen after sign-in and before the grant, which makes two trips for a
  new person (2026-12-12; replaces "before the trip to the wallet").
- One registration per (owner, manager, agent).
- Objects the verifier already has are sent by hash (2026-12-10; replaces
  "size is not a concern", which predates ML-DSA signatures).
- Limits are enforced by whoever holds the person's money, from a direct
  relationship with them, and are the manager's own account state. No
  limit rides in a record-audience grant and none is written to the record
  (2026-12-11).
- The paymaster is an audience the person grants the manager at,
  with a ceiling by default; the manager presents that grant itself, and
  the agent never does. Grants for the common paymasters ride on the first
  approval (2026-12-11).

## Later, on the manager's side

Not part of this protocol change. The owner confirms a new agent, a raised
limit or an over-limit deal with a signature from their own device, and the
manager publishes those signatures on the public record. Spending that no
such signature covers is then evidence against the manager. Build when real
money arrives.
