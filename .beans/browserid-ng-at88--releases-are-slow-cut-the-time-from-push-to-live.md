---
# browserid-ng-at88
title: 'Releases are slow: cut the time from push to live'
status: completed
type: task
priority: high
created_at: 2026-12-07T20:11:59Z
updated_at: 2026-12-08T00:40:45Z
blocked_by:
    - browserid-ng-zjyw
---

Dan, 2026-12-07 (during the v2 cutover): releases are very slow, look at what can speed them up.

Measured on mingo today:

- Warm release (no sbo pin change): about 2 minutes end to end.
- Release with a new sbo pin: daemon image check 8.5 min, then deploy-daemon builds the image AGAIN for 12.5 min, about 21 min in total (run 47865392213). mingo's own deploy job also rebuilt for 5 min after its check had built the same image.
- browserid-ng: about 10 min of checks (e2e) before any deploy, for a one-line static file change.

## Candidates, biggest first

- [x] Build each image once: the check job pushes the image it built and probed to GHCR by commit sha; the deploy job only runs git:from-image. Removes the second build in every repo.
- [x] Find why a new sbo rev compiles the daemon cold (found: ARG SBO_REV in the build stage keyed the cook layer; see the work log) when its dependencies did not change (cargo-chef cook layer missing the gha cache? check and deploy jobs using different cache scopes?). Read the build logs of run 47865392213.
- Publish the daemon image from the sbo repo: not done, no longer needed for speed (daemon image builds in 88 s).
- [x] browserid-ng: see which checks dominate the 10 minutes (e2e, image builds) and whether they can run in parallel or be skipped by changed paths without weakening the gate (Dan to approve any check that would be skipped).
- [x] Record before/after timings per repo (Results table below).

Order (Dan, 2026-12-07): after the sign-in UX work (browserid-ng-zjyw), which is more urgent.

Do together with the staging setup (browserid-ng-poco): build once, deploy to staging, promote the same image.

## 2026-12-08: work log (Dan: optimize on your own, deploy as needed, until options are exhausted)

Baselines measured from release runs on 2026-12-07:

- browserid-ng: 19 min push to live. rc / rust 15 min (workspace tests 14.5: 3 min compile + 11 min running, unoptimized bcrypt cost 12 and curve arithmetic); e2e job 8 min (image build 2.5, install 0.75, playwright 4.5 on one worker); deploy 3.5 (second image build 1.5, dokku 1.5).
- mingo with a new sbo pin: 22 min. Daemon image built twice (706 s in the check, 462 s in the deploy), mingo image twice (211 s + 215 s), dokku about 110 s each.
- browserid-pay: 13.5 min. Four images, each built twice (about 190 s + 180 s), no dependency caching; four dokku deploys at once take 5 to 6 min each on the hobby host (1 vCPU, 1 GB, 18 apps).
- browserid-bsky: already one cache scope and a cached dependency layer; about 4 min. Nothing to do. (Its release run is red on the known npm publish 404, unrelated.)
- sbo: no deploy; checks 5.5 min.

Causes found:

1. Tests run against unoptimized dependencies (browserid-ng).
2. In mingo and pay every deploy workflow wrote the default gha cache scope with mode=max, so each replaced the others' cache; and the check jobs wrote an rc-* scope the deploys never read. Every image compiled twice. mingo's Actions cache was also over the 10 GB limit (11.3 GB), so entries were being evicted.
3. deploy/sbo-daemon/Dockerfile declared ARG SBO_REV in the build stage, which is part of the cache key of the cook RUN: every pin bump re-cooked rocksdb and risc0.
4. pay's Dockerfiles had no dependency layer.
5. deploy/mingo/Dockerfile copied the whole repo (with .git) into the Rust stages.

Changes:

- browserid-ng 1c29b5b: deps optimized in dev/test profile; e2e in 3 shards; rc broker build shares the deploy's cache scope; playwright browser cache.
- mingo 043bd29: one scope per image shared by check and deploy; ARG removed; narrow COPY; .dockerignore.
- browserid-pay ca21774: cargo-chef layer in all four Dockerfiles; one scope per image; crates/chain change now deploys pay and judge (it was in no app's filter).

First runs with the changes (caches cold, since profiles and Dockerfiles changed):

- browserid-ng 1c29b5b: 9.5 min (was 17 to 19). rust 468 s, slowest e2e shard 463 s, deploy 101 s (its build is now a cache hit).
- mingo 043bd29: builds once (deploy build under 25 s), but 17 min total: dokku took 475 s per app.
- browserid-pay ca21774: same picture, dokku 530 s per app.
- Cause: mingo and pay released at the same time, so six dokku deploys ran at once on the hobby host (1 vCPU, 1 GB; load average 30). One deploy alone is about 90 s there; N at once take about N x 90 s each.

## Results (2026-12-08)

| Repo | Before | After |
|---|---|---|
| browserid-ng, broker change | 17 to 19 min | about 6 min (checks 4.2 min warm, deploy 1.7 min) |
| mingo, new sbo pin: daemon image build | 706 s + 462 s | 88 s, once (measured on a throwaway branch, rc run 47952347408) |
| mingo / pay: image builds | each twice, 3 to 12 min | once; the deploy's build is a cache hit (under 25 s) |
| mingo / pay: dokku step | 90 s per app alone | unchanged; N apps at once take about N x 90 s each |

Later browserid-ng commits: 75c74ee (rust tests in two jobs; rust-cache prefix-key v1-rust, because the key does not cover profiles and the old cache made every run recompile all deps), four e2e shards.

## What is left, and why I stopped

- The hobby host is now the floor for mingo and pay: 1 vCPU, 1 GB, 18 apps. A pay release deploys four apps, about 6 min of dokku work whatever the order. A second vCPU would roughly halve it. Dan's decision (cost); not done.
- dokku per-deploy overhead (10 s uptime check, nginx rebuilt twice, cron file): an app.json HTTP healthcheck would save about 7 s per app. Not done, small.
- browserid-ng floor is the broker's 50 test binaries (2.5 min compile) and one slow e2e shard (136 s). Further splitting has little left to give.
- Publishing the daemon image from the sbo repo is no longer needed for speed (88 s).
- Skipping checks by changed path (for example static-only changes) would cut more but weakens the gate: needs Dan's approval, not done.
- browserid-bsky and sbo needed nothing.
- Staging and promote-the-same-image stay with browserid-ng-poco.

## Summary of Changes

Push to live went from 17 to 19 minutes to about 6 in browserid-ng; mingo and pay build each image once; the daemon image builds in 88 s on a new sbo pin. Since then: staging and promote (a single-app promote is about 2 minutes) and bean-only pushes no longer start a run (2026-12-10). Not done, each Dan's call: a second vCPU on the hobby host (the floor for mingo and pay), skipping checks by changed path. The app.json healthcheck is part of 4c8h. Closed 2026-12-10.
