# Fallback IdP v1: native-client issuance

Status: draft, 2026-08-28. Companion to `registry-api-v1.md`. Wire
examples follow the §6 resolution.

## 1. The model

Four parties. Each is chosen independently, and the APIs between them
are identical no matter who runs which — browserid.me runs all of
them by default, but any piece can be replaced.

- **RP** — requests a login (`navigator.id`, core §2). Decides which
  fallback IdPs it accepts (core §8.1); its verifier enforces that.
- **Wallet** — the user agent. Native app or the browserid.me web
  wallet. Holds the keys and drives every step below.
- **IdP** — issues device + config certs. The identity's domain
  determines it: the domain's own IdP if it has one, otherwise a
  **fallback IdP** the wallet is configured with. To be usable, the
  fallback must be one the user's RPs accept (§8.1).
- **Registry** (registry-api-v1) — records devices and warrants,
  hosts the approvals inbox. Wallet configuration; the web wallet
  hardcodes browserid.me, a native wallet may not.

The wallet connects the dots itself: it discovers the IdP, runs the
issuance ceremony there, then registers the result at its registry.
It MUST NOT assume the IdP and registry talk to each other — even
when they are the same host.

A fallback IdP presents itself to the wallet exactly as a primary
does: same discovery keys, same ceremony page. The wallet has one
issuance flow that never needs to know which kind of issuer it
reached — the reference wallet runs a single ceremony lane for both
and holds no issuer cookies. (Its issuer *resolution* still leans on
the broker's `address_info` as a discovery convenience; client-side
core §3 DNSSEC discovery remains future work.)

## 2. Discovery

1. Discover the identity's domain (core §3). If it publishes an IdP,
   that is the issuer.
2. Otherwise the issuer is the wallet's configured fallback IdP.

The issuer's key comes solely from the domain's DNSSEC `_browserid`
record (core §3). The support document carries no key; a client MUST
ignore any key material served in it, and MUST treat a DNSSEC
failure as a hard reject rather than trusting a TLS-served answer.

The issuer's support document (`/.well-known/browserid`) supplies:

| Key | Meaning |
|---|---|
| `device-authorization` | The ceremony page (§3). |
| `access-cert` | The access-cert mint (core §5). |
| `wallet-origins` | OPTIONAL. The http(s) return origins this issuer accepts (§3.1). Advisory: lets a web wallet fail before the user signs in. Loopback and custom-scheme origins are always accepted and are not listed. |

A fallback IdP MUST advertise both — the same keys as a primary.
(`/wsapi/address_info` is not part of this contract; it exists for
the web dialog, which cannot run discovery itself.)

The reference fallback IdP advertises both: its ceremony page is
mounted at `/device-authorize` over the broker-session backend, and
its one issuance core also serves the web dialog (the legacy
`/auth/device_cert` batch lane is retired).

## 3. The ceremony page

### 3.1 Contract

The wallet opens `device-authorization` with fragment parameters
`email`, `device_pubkey`, `config_pubkey`, `return_origin`,
`return_url`, and optionally `holder`. The two keys are typed keys
(core §2); `holder` is one this issuer assigned the wallet at an
earlier issuance. Fragments are never sent to the server. The wallet
intercepts the navigation to `return_url`:

    return_url#device_cert=…&config_cert=…      success
    return_url#device_error=…                   refusal

The certs bind the fragment's public keys, so whoever receives the
return receives a config cert for the user's identity bound to keys
they chose — a warrant-signing takeover. The ceremony authenticates
the user; `return_origin` is the only thing that says which wallet is
asking. The issuer therefore MUST deliver only to an **accepted
return origin**, and MUST reject unless `return_url` is same-origin
with that `return_origin`. Accepted return origins are:

- a loopback origin (`http://127.0.0.1:*`, `http://[::1]:*`,
  `http://localhost:*`) — always accepted;
- a custom-scheme origin (any non-http(s) scheme) — always accepted;
- a trusted web wallet: an http(s) origin on the issuer's configured
  list.

The first two can only be received by code already running on the
user's machine, so a web page cannot claim them; no issuer may
refuse them. The third is issuer policy, not protocol: which web
wallets to trust is a deployment decision, and an issuer MAY trust
none. Any other origin is refused with `return_origin_not_allowed`
(§6). The check MUST be enforced on the issuance endpoint, not only
in the page, so a page regression cannot reopen it.

This closes the drive-by case (a page that opens the ceremony with
its own keys). It does not cover a local attacker who squats a
loopback port or a custom scheme, nor consent phishing through a
trusted wallet; those require the issuer to have an existing device
approve a new one, which this version does not specify.

The page may be rendered in an embedded window or the system
browser; the contract is the same. Embedded with a persistent
partition is RECOMMENDED: interception is simple and a live session
makes re-issuance ceremony-free. Tradeoff: no access to the system
browser's password manager.

### 3.2 Requirements on the issuer

Everything between invocation and return is the issuer's UX:
sign-in, account creation, password reset, re-verification, bridge
proof. No credential ever crosses a native API. The outcome MUST
satisfy:

- **The issuer issues on proof of the address.** Like any issuer,
  the fallback issues certs for an address to whoever proves control
  of it now: a code mailed to it, or a bridge sign-in that shows
  control of it. Whether the device asking is on the account that
  holds the address is not the issuer's question. A relying party
  can count on this and nothing more: a cert means the address was
  proved, not that the account's rule was met.
- **Adding the device is the registry's, and the wallet's to ask
  for.** The account's add-a-device rule (registry-api-v1 §5.2.7)
  governs enrolment, the account's other addresses and everything
  account-wide. A wallet SHOULD NOT sign in with a cert until its
  device is on the account; that is the wallet's behaviour, for the
  person's sake, and not a security boundary. The page hands the
  wallet an enrolment token only when what it saw meets the rule
  (§3.3); otherwise the wallet takes the cert to the registry and
  runs the add-a-device step there (approval from an enrolled device,
  the account password, more of the account's addresses, or moving
  the address to a new account, registry-api-v1 §4.1 rule 1).
- **A device not on the account gets a short cert.** Issued on a
  proof that does not meet the account's rule, to a device with no
  login key to renew on, the certs last 24 hours. An enrolled device
  renews on its login key (§3.3, subject to the account's mint
  rule). A bridge-proofed address needs a live bridge grant every
  time, whatever device asks.
- **A reset may start from the proof.** A password reset started in
  the session that just proved the address needs no second proof of
  it. The reference broker: `POST /wsapi/stage_mailbox_code`,
  `complete_mailbox_code`, `mailbox_reset`.
- **The domain's current answer decides.** How a domain's addresses
  are proved can change: the domain brings its own issuer online, or
  the fallback issuer gains a bridge it knows covers the domain
  (Google sign-in for gmail.com; a resolved Bluesky handle domain).
  The fallback issuer works out the current answer whenever anyone
  asks about an address at the domain (the lookup, an issuance, an
  access-cert mint). When it differs from the answer certs were
  issued under:
  1. Every cert the fallback issuer issued for the domain under the
     earlier answer is revoked at once, agent identities included,
     with no action by the people holding them.
  2. From then on it issues for the domain only under the current
     answer, and nothing at all once the domain has its own issuer.
     An enrolled device asking on its login key is refused like any
     other; the wallet goes back to the address's lookup and sign-in,
     as for a first sign-in.

  A bridge is required only where it is known to work. A domain that
  merely looks bridged (mail hosted at Google) keeps both proofs:
  a mailed code or the bridge. There the page tries the bridge first
  and mails a code only when the person asks for one; the address's
  record follows whichever proof was made last, and certs issued
  under the other stop working. A lookup that fails changes nothing.
- **A bridge sign-in that shows control of the mailbox counts as a
  mailed code.** A Google sign-in for a gmail.com address, or one
  whose answer names the address's hosted domain, proves the mailbox
  as a mailed code does, with the same effect: certs for the
  address, an enrolment token when the one proof meets the account's
  rule, and a session from which a password reset may start. Where
  the bridge is required (gmail.com), no code is mailed at all.
- **A bridge sign-in is for the address as asked.** Where one mailbox
  answers to several spellings (gmail.com: dots, `+tag`), the bridge
  proves the mailbox and the identity is the address the person asked
  for. An address an account already holds keeps its spelling; a new
  one has its dots dropped and keeps its `+tag`, so a `+tag` address
  is an identity of its own, proved by the same sign-in as the plain
  one. An agent identity is never signed in to directly.
- **A password reset is announced.** When a reset applies, the issuer
  mails every address on the account that the password was reset.
  The notice carries no code and no link.
- **Verification freshness is issuer policy.** Verification does not
  last forever; when the issuer considers it stale (age, password
  reset), the page re-runs the mailbox ceremony before returning
  certs. (Not yet enforced by the broker: `verified_at` is currently
  write-only.)
- **The wallet's holder.** The certs bind the fragment's keys to the
  `holder` the wallet named, when it is one of the account's device
  holders, else to one the issuer assigns fresh — never one taken from
  the page's own browser session. The resulting device is the wallet,
  not the browser the ceremony ran in. Same rule as the primary lane.
- **An issuer session is an identity session until the device is
  enrolled.** An issuer that is also the registry MUST NOT let an
  issuer session (a browser cookie, say) read or manage the account
  beyond the identity it proved until the device is enrolled at the
  registry: no address list, no account-wide changes, no issuance
  for a sibling identity. Enrolment is the registry's login (registry
  §4.2, §4.3); the issuer learns of it by a broker-private bind of the
  session to the enrolled login key (the broker's
  `POST /wsapi/session_admit`, called under the registry session).
- **A config cert covers the address's sub-addresses.** By core
  §4.6 a config cert for `user@d` vouches for `user+tag@d`, the form
  the holder's derived agent identities take; the fallback lists the
  wildcard `local+*@domain` to say so. Whoever proves the address
  therefore holds that authority too, on the account or not, as with
  any issuer's cert for an address.
- **Per-key status refs** on both certs (core §6.3). One documented
  exception: the browser-mediated FedCM path (core §6.3) mints a
  throwaway config cert and login warrant for a presentation that
  expires within five minutes; those carry no status ref, since the
  objects outlive nothing a ref could revoke.

### 3.3 Co-located issuer and registry

Nothing above assumes the issuer and the wallet's registry are the
same entity, and a wallet MUST NOT assume it either. When they are —
the wallet finds the same origin serving both `device-authorization`
and the registry's `endpoint` (registry-api-v1 §5.1) — two things
follow, both optional for the issuer and both discovered, never
configured:

- **The ceremony can log the wallet in.** The success return MAY
  carry `login=<token>`, a one-time registry login token
  (registry-api-v1 §4.2 `login_page`), when what the ceremony proved
  meets the account's add-a-device rule (registry-api-v1 §5.2.7): a
  password typed here, an approval from an enrolled device given
  during the ceremony, or the identity itself on an account whose
  rule that satisfies. The wallet spends it at `POST /api/v1/login`
  with its login key, and needs no second ceremony. Absent, the wallet
  runs the registry's login page as it always could.
- **A login key can re-issue.** The issuance endpoint accepts a
  registry session — `Authorization: Bearer` and the §4.4 `Proof`
  header by the wallet's enrolled login key, `bh` over the body — in
  place of the ceremony, for the identities the issuer vouches for
  itself (the reference broker: plain mailboxes and agent identities),
  subject to the account's mint rule. Bridged and primary identities
  are never issued this way: their proof is live at the bridge or the
  primary, whatever key asks. Certs issued on a login key are recorded
  under it, as an attach would record them.

The reference broker implements both: `/device/issue` answers `login`
when asked (`want_login`) and takes the registry session form.

## 4. Registration

Issuance yields certs. The wallet then records them at its configured
registry through the registry's own account API (registry-api-v1 §5.2);
there is no issuance-specific registration call:

1. `POST /api/v1/accounts/lookup` with the new certs and their
   possession proofs — which account, if any, holds the identity.
2. No account: `POST /api/v1/accounts` with the fresh config cert, the
   wallet's login key, and the certs — creates the account, records
   the certs, and opens the first session. An account: open a session
   with `POST /api/v1/login` — spending the `login` token the ceremony
   returned (§3.3), the registry's login page, or a stored login key.
3. Under that session, `POST /api/v1/account/attach { identity, certs }`
   — records both certs under the session's login key. (`accounts`
   already recorded them in the no-account case.)

The registry applies its validity bar to each cert (registry-api-v1
§7.1): the issuer is the domain's DNSSEC-published IdP or one in the
registry operator's accepted-fallback set (the registry-side mirror of
the RP rule, core §8.1; the reference registry's default set is its
own domain), the signature verifies, the cert is unexpired and
unrevoked, both certs share one holder, and the identity is one the
account holds. Attach is idempotent on public key.

Rules:

- Registration is always the wallet's act. An issuer that also runs
  a registry MAY pre-record its own issuances, but wallets MUST NOT
  rely on that — the flow above is identical whether or not the
  issuer and registry are the same host.
- A registry is free to refuse issuers outside its accepted set;
  wallet configuration should pair a fallback IdP with a registry
  that accepts it (issuer == registry always composes).
- One registry per identity in v1.

## 5. The registry `browser` object

Registry-api-v1 §5.5 reserves a `browser` object in the registry's
discovery and delegates its keys here. One key in v1:

| Key | Opens |
|---|---|
| `account` | The registry's account-management page (devices, warrants, approvals). |

Clients MUST ignore unknown keys. Issuer-side ceremonies need no
keys here — they live behind `device_authorization` (§3).

## 6. Errors

`device_error` carries a short reason. Recognized values are
`cancelled`, `email_mismatch`, `policy_refused`, `unsupported_key`,
`return_origin_not_allowed` (§3.1; delivered to no one — the page
shows it, since there is no accepted origin to return to);
the set is open, and a wallet MUST treat any unrecognized value as a
generic refusal. Discovery errors are core §3; registration errors
are registry-api-v1 §7.

## 7. Decision log

Resolved (2026-08-28 review):

1. **No native credential lane.** Passwords, codes, and proofs stay
   inside the ceremony page. Password-over-API is scriptable attack
   surface; client-side digests defeat nothing against bcrypt
   storage; PAKE/passkeys are protocol-wide successors.
2. **The fallback presents as a primary**; `address_info` is not
   part of the native contract.
3. **Issuance bar unchanged** (the session lane's bar). Verification
   max-age is issuer policy, not spec: browserid.me uses 90 days.
4. **Holder matches the primary lane** — issuer-assigned, fresh,
   never the ceremony page's session state.
5. **Registration is always wallet-driven** through the registry
   API; issuer-side recording is an internal convenience nothing may
   depend on. The calls are registry-api-v1 §5.2 `accounts`, `login`,
   and `attach` (§4; an earlier draft named a `devices/register`
   endpoint that was folded into `attach`).
6. **Fallback choice is bounded by RP acceptance** (core §8.1),
   enforced at verification. Gap: the native wallet lane does not
   yet forward the RP's `acceptedFallbacks`.
7. **Config-cert coverage tracks the authentication bar** (§3.2):
   the `local+*@domain` wildcard is allowed only when the ceremony
   reached the bar. Revised 2026-12-07: a weaker proof (a mailed code
   that does not add the device) issued nothing. Revised again
   2026-12-09: it issues a short cert, as every other issuer would
   for a proved address; enrolment is the registry's. The config
   cert covers the sub-addresses as always (core §4.6), so this
   item no longer restricts anything. Consolidation of the broker's three issuance
   lanes onto one core is a broker implementation task.
8. **Return origins are issuer-accepted, native by construction**
   (§3.1). The ceremony authenticates the user, never the wallet, so
   any web page could otherwise obtain a victim-identity config cert
   bound to its own keys. Loopback and custom-scheme origins are
   always accepted; http(s) origins only from the issuer's trusted
   list. The list is deployment policy so no wallet vendor is
   privileged by the protocol, while native wallets can never be
   locked out. Existing-device approval of new devices remains the
   structural fix for local attackers and consent phishing.
