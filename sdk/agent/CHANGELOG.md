# @browserid-ng/agent changelog

## 2.2.0

- `ManagerClient` registration takes `renew: true`, for an agent the owner is
  connecting again after it was cut off. Without it the registry now refuses
  (`409 conflict/agent_revoked`): registering again to look no longer undoes a
  cut-off.

## 2.1.1

README only: the signing algorithm is ML-DSA-44 and Node 24.7 or later is
needed, as since 2.0.0. No code change.

## 2.1.0

Managed agents (protocol §5, §7.7): `AgentManager` registers agents at an
owner's registry and signs their agent records; `DeviceAgent.addManagedGrant`
holds the five objects a manager hands over, and `assertionFor` then presents
seven. Also `grantExpiry`, `isManagedGrant`, `storedManagedGrants`,
`AgentRecordExpiredError`, `narrowingError`, `objectHash`.

## 2.0.0

Breaking: browserid protocol v2. Ed25519 is gone. Keys are typed
(`mldsa44:` or `rsa3072-pss-sha256:`), agents generate ML-DSA-44 keys, and
issuers are resolved through the `v=browserid2` record (real DNSSEC at the
bar, else the attester). A 1.x credential file cannot be used: provision
again. Requires Node 24.7 or later. Works only against a v2 broker.

## 1.0.0

Breaking (audit 2026-11, W4-44): the legacy provisioning-cert lane is gone.
`Agent`, `Credential`, `NeedCredentialError`, `InvalidCredentialError`,
`AmbiguousNameError` and the provisioning helpers (`mintRequest`,
`revokeRequest`, `warrantRequest`, `bundle`, `backedPresentation`,
`parseCert`, `parseWarrant`, `generatedName`) are no longer exported. That
lane spoke a protocol the broker stopped serving (`/provision/endorse` and
`/provision/mint` 404; `/warrant/request` expects `device_cert`+`identity`+
`grants`, and the poll answers `grants`, not `warrants`), and it kept the
cleartext `secret_key` credential file format alive. Migrate to
`requestProvision` + `DeviceAgent` (the only lane since 0.5).

Hardening (audit 2026-11):
- W4-41: `DeviceAgent` takes its IdP from the SIGNED device cert's `iss`;
  a credential `idp` or `access_mint` on another host, or a non-https mint
  URL off the loopback, is refused.
- W4-42: `KeyPair` seeds and the `DeviceAgent` credential live in private
  fields; `util.inspect`, `console.log` and `JSON.stringify` never print
  key material. `kp.seed` and `agent.credential` remain explicit reads.

`scopeName` / `scopeEntryEq` stay exported (now from `src/scopes.mjs`).
