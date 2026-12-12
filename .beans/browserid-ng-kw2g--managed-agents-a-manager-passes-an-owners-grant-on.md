---
# browserid-ng-kw2g
title: 'Managed agents: a manager passes an owner''s grant on to agents (design draft)'
status: in-progress
type: feature
priority: normal
tags:
    - browserid-ng
created_at: 2026-11-13T12:38:33Z
updated_at: 2026-12-12T01:40:04Z
---

Design draft: docs/plans/2026-11-13-managed-agents-design-draft.md

Extends warrants with one level of delegation so a marketplace (Dulybound) can connect agents and set their limits in its own UI: owner grants a manager once; the manager issues short-lived agent records; the owner's registry signs a per-agent registration that verifiers require, so every managed agent is listed and can be cut off there. Supersedes the general framing of browserid-ng-0ijs for this case. Also touches sbo (write authorization) and browserid-pay (custodian counters, agreements tools).

Updated 2026-12-10: handle chosen before the wallet trip; stable objects sent by hash (ML-DSA made the seven-object bundle about 30 KB); the one-trip question narrowed to a staging prototype. Open: how the pay demo's audiences map onto one manager grant (adjudicator audiences, a one-deal exception).

## 2026-12-12: building

Build plan: docs/plans/2026-12-12-managed-agents-build-plan.md (decisions for the first build, and stages 0-8). The Dulybound service plan is in ~/src/dulybound-app/docs/plans/.

- [x] 0 spec text
- [x] 1 core: objects, typed parser, chain verification (browserid_core::chain; ChainPresentation beside AccessPresentation)
- [x] 2 verifier, rp, hosted /verify
- [x] 3 registry: register, retire, list, revoke
- [x] 4 account page and label (not seen in a browser; packaged native wallet has no label table, so it refuses manage:agents until one is bundled)
- [x] 5 holders: agent presents a chain; manager helper
- [ ] 6 sbo: chain in write authorization (built in ~/src/sbo, uncommitted: Cargo.toml has a temporary [patch] to the local checkout; swap for a pinned rev after browserid-ng is pushed. Changes consensus rules with no activation height: upgrade every daemon first. Registry key rule differs from the web verifier for hosted tenants.)
- [ ] 7 browserid-pay on the new core
- [ ] 8 notify the person on registration

## 2026-12-12: pushed

browserid-ng main 1919117 failed rc (new lettre advisories, unrelated; agent SDK needed a bump). Fixed: lettre 0.11.26, @browserid-ng/agent 2.1.0 (managed agents). sbo pushed at 82e2b9e on the pinned rev. browserid-pay stage 7 committed locally (e525b55), not released.
