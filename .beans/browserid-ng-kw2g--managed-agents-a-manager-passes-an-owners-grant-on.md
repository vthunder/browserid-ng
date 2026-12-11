---
# browserid-ng-kw2g
title: 'Managed agents: a manager passes an owner''s grant on to agents (design draft)'
status: draft
type: feature
priority: normal
tags:
    - browserid-ng
created_at: 2026-11-13T12:38:33Z
updated_at: 2026-12-10T12:42:41Z
---

Design draft: docs/plans/2026-11-13-managed-agents-design-draft.md

Extends warrants with one level of delegation so a marketplace (Dulybound) can connect agents and set their limits in its own UI: owner grants a manager once; the manager issues short-lived agent records; the owner's registry signs a per-agent registration that verifiers require, so every managed agent is listed and can be cut off there. Supersedes the general framing of browserid-ng-0ijs for this case. Also touches sbo (write authorization) and browserid-pay (custodian counters, agreements tools).

Updated 2026-12-10: handle chosen before the wallet trip; stable objects sent by hash (ML-DSA made the seven-object bundle about 30 KB); the one-trip question narrowed to a staging prototype. Open: how the pay demo's audiences map onto one manager grant (adjudicator audiences, a one-deal exception).
