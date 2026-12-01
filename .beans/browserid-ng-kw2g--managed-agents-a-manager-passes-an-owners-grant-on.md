---
# browserid-ng-kw2g
title: 'Managed agents: a manager passes an owner''s grant on to agents (design draft)'
status: draft
type: feature
tags:
    - browserid-ng
created_at: 2026-11-13T12:38:33Z
updated_at: 2026-11-13T12:38:33Z
---

Design draft: docs/plans/2026-11-13-managed-agents-design-draft.md

Extends warrants with one level of delegation so a marketplace (Dulybound) can connect agents and set their limits in its own UI: owner grants a manager once; the manager issues short-lived agent records; the owner's registry signs a per-agent registration that verifiers require, so every managed agent is listed and can be cut off there. Supersedes the general framing of browserid-ng-0ijs for this case. Also touches sbo (write authorization) and browserid-pay (custodian counters, agreements tools).

Nine open questions are listed at the end of the draft.
