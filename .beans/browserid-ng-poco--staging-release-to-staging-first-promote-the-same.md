---
# browserid-ng-poco
title: 'Staging: release to staging first, promote the same image to production'
status: todo
type: feature
priority: high
created_at: 2026-12-07T21:20:05Z
updated_at: 2026-12-07T21:20:05Z
blocked_by:
    - browserid-ng-zjyw
---

Dan, 2026-12-07 (after the v2 cutover). Do after the sign-in UX work (browserid-ng-zjyw), together with release speed (browserid-ng-at88): largely the same work.

## Decisions (Dan)

- Reuse the rehearsal setup (id-v2, mingo-v2, da-v2 with their keys, DNS, attester registration and a daemon off the production chain) rather than build new. They are no longer to be removed in the cutover cleanup.
- Rename to 'staging' hostnames and app names (minor, but do it once here so the v2 names do not stick).
- Flow: a push to main runs the checks and deploys to staging; a scripted run passes; then one command or Dan's approval deploys the SAME already-built image to production. This replaces 'push to main is the release' (update ~/.claude/CLAUDE.md, the release docs and the release-gated memory note).

## Why

Four bugs reached production on cutover day because the rehearsal did not include the case: hosted tenant sign-in through the proxy (oversized cookie, 502), +tag sign-in at a hosted domain, agent approval under a hosted identity (browserid-ng-9pbz), pay/judge writing as hosted identities (sbo-f5e3).

## Todo

- [ ] Inventory the rehearsal apps, workflows, secrets (sandmill-infra) and DNS; write the staging layout
- [ ] Staging hostnames: give Dan the exact DNS records (Host/Type/Value), incl. _browserid records; rename the dokku apps
- [ ] Add what the rehearsal lacked: a hosted tenant domain, pay and judge (and index/relay), wallet, mcp-demo; bsky bridge if cheap
- [ ] Scripted staging run after each deploy covering: hosted tenant sign-in through the proxy, +tag sign-in, agent approval under a hosted identity, a pay/judge chain write, mingo join and post
- [ ] Release workflow in the five repos: checks -> build once, push image by sha -> deploy staging -> scripted run -> promote the same image to production on approval (shared with at88)
- [ ] Decide what staging's daemon follows (its own chain/app id) and how it is reset
- [ ] Update CLAUDE.md release section, runbook and memory; remove the v2-image workflows once replaced
