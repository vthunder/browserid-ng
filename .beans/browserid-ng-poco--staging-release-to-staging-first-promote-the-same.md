---
# browserid-ng-poco
title: 'Staging: release to staging first, promote the same image to production'
status: completed
type: feature
priority: high
created_at: 2026-12-07T21:20:05Z
updated_at: 2026-12-08T15:17:02Z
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

- [x] Inventory the rehearsal apps, workflows, secrets (sandmill-infra) and DNS; write the staging layout
- [x] Staging hostnames: give Dan the exact DNS records (Host/Type/Value), incl. _browserid records; rename the dokku apps
- [x] Add what the rehearsal lacked: a hosted tenant domain, pay and judge (and index/relay), wallet, mcp-demo; bsky bridge if cheap
- [x] Scripted staging run after each deploy covering: hosted tenant sign-in through the proxy, +tag sign-in, agent approval under a hosted identity, a pay/judge chain write, mingo join and post
- [x] Release workflow in the five repos: checks -> build once, push image by sha -> deploy staging -> scripted run -> promote the same image to production on approval (shared with at88)
- [x] Decide what staging's daemon follows (its own chain/app id) and how it is reset
- [x] Update CLAUDE.md release section, runbook and memory; remove the v2-image workflows once replaced

## 2026-12-08 (Dan): scope and promote

- Promote is manual and not per push: several pushes go to staging, Dan tests by hand, then promotes when satisfied. No automatic promote planned.
- The scripted staging run is split out (browserid-ng-mbag); this bean is only the staging setup.
- Dan is undecided on whether to do this now (cost vs return). Will not grow a host to 4 GB for it.
- Measured 2026-12-08: hobby host 1 vCPU / 1 GB, 406 MB available, 205 MB swap in use, 18 containers totalling about 170 MB; the three rehearsal apps use about 35 MB. Identity host 1 vCPU / 2 GB, 1 GB available. Memory is not the limit; one vCPU serializing deploys (about 90 s each) is.

## 2026-12-08: built (v2 branch, not yet on main)

- Dan: also rename, mingo is enough as the staging site. Names: id-staging / mingo-staging / da-staging on dsp.fyi (apps and hostnames).
- Hobby host: the three apps renamed (apps:rename, storage moved), both old and new hostnames served with certificates, audit clean; sandmill-infra 963ceb4.
- browserid-ng workflows: deploy-*.yml became stage-*.yml (build, push :<commit> and :staging; the broker also deploys to id-staging); promote.yml (by hand) deploys :staging by digest to production and moves :production and :latest; make promote / promote-plan; v2-image.yml removed.
- publish.yml unchanged: a version bump still publishes when it passes the checks on main, before any promote.
- Waiting on Dan: _browserid TXT records for the two new names; a browserid-ng CI key on the hobby host (hosts/hobby.conf excludes it today); go-ahead to put the workflows on main.

- 2026-12-08 later: Dan set the two _browserid TXT records (and A records for both names) and removed the -v2 records. Attester signs both new names. Key browserid-ng-staging-ci made and authorized on the hobby host only (identity skips it); repo secret DOKKU_STAGING_SSH_KEY, variables DOKKU_STAGING_HOST and DOKKU_STAGING_KNOWN_HOSTS set. Staging broker now BROKER_DOMAIN=id-staging.dsp.fyi (sandmill-infra aed4130). Left: push workflows to main (Dan's go-ahead), mingo-staging hostname switch with a new staging genesis, drop old hostnames, delete v2 branches, CLAUDE.md and memory.

## Summary of Changes

Done 2026-12-08. Notes on the todo list above: the extra staging apps (hosted tenant, pay, judge, wallet, mcp-demo) were dropped (Dan: mingo is enough); the scripted run is browserid-ng-mbag; pay, bsky and sbo keep push-to-main deploys.

- Staging: id-staging.dsp.fyi (broker), mingo-staging.dsp.fyi, da-staging.dsp.fyi on the hobby host, attester-signed, on fresh databases and a new local-chain genesis (old data moved to old-v2/ in each storage dir). Throwaway staging sys keyring was in the session scratchpad only.
- browserid-ng and mingo: push to main = checks, then stage (:staging tag, staging apps); promote.yml by hand deploys :staging by digest to production and moves :production and :latest. make promote-plan / make promote. v2-image workflows gone.
- Verified: both release runs green on main; mingo promote dry run lists the pending change; scripts/v2-rehearsal/mingo-post.mjs passes on staging (code sign-up, approval, join, post confirmed on chain).
- Found on staging: browserid-ng bug bean for the password step before an approval; mingo-odrz (render error right after sign-in).
- Staging broker sends no mail: read codes with `dokku logs id-staging`.
