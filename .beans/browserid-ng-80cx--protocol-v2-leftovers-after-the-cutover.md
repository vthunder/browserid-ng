---
# browserid-ng-80cx
title: 'Protocol v2: leftovers after the cutover'
status: todo
type: task
priority: normal
created_at: 2026-12-10T09:03:27Z
updated_at: 2026-12-10T09:03:27Z
---

Collected 2026-12-10 from the v2 beans (wx0s, 73rb, m9sq, qh7n, 8i5q) when they were closed. v2 has been in production since 2026-12-07. None of these was re-checked beyond what each line says.

- [ ] Dependency ranges still say -rc.1: sdk/mcp-auth, sdk/gate, sdk/wallet (agent ^2.0.0-rc.1, mcp-auth ^0.7.0-rc.1); browserid-pay demo, sdk/agreements, sdk/agreements-mcp; then pay's lockfiles
- [ ] Verify the guestbook and python MCP demos against v2 (an agent call end to end)
- [ ] browserid-dnssec: denials from a real chain (covering NSEC / NSEC3) were not recognized on 2026-12-06; check whether that is still so and whether it is reachable
- [ ] Tenant key rotation for hosted domains (hosted holders derive from the tenant key secret); /domains copy
- [ ] Registry, fallback-IdP and agent-provisioning specs: v2 wording owed (the protocol spec has it)
- [ ] Attester: release workflow and a CI deploy key (deploys are by hand; repo has ci.yml only). Notice email is bean 44l2
- [ ] Tenant admin locked out when every address of theirs is at the tenant domain
- [ ] Hosted sign-in through the proxy has no browser test
- [ ] mingo: stale live-test / seed scripts
- [ ] Agents provisioned before v2 need provisioning again (github-mcp)
- [ ] A sign-in run in a real browser other than Playwright's Chromium (Safari, Firefox, a phone)
- [ ] scripts/e2e/*.mjs smoke scripts and wallet/e2e.mjs: stale or not run on v2
