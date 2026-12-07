---
# browserid-ng-at88
title: 'Releases are slow: cut the time from push to live'
status: in-progress
type: task
priority: high
created_at: 2026-12-07T20:11:59Z
updated_at: 2026-12-07T23:55:49Z
blocked_by:
    - browserid-ng-zjyw
---

Dan, 2026-12-07 (during the v2 cutover): releases are very slow, look at what can speed them up.

Measured on mingo today:

- Warm release (no sbo pin change): about 2 minutes end to end.
- Release with a new sbo pin: daemon image check 8.5 min, then deploy-daemon builds the image AGAIN for 12.5 min, about 21 min in total (run 47865392213). mingo's own deploy job also rebuilt for 5 min after its check had built the same image.
- browserid-ng: about 10 min of checks (e2e) before any deploy, for a one-line static file change.

## Candidates, biggest first

- [ ] Build each image once: the check job pushes the image it built and probed to GHCR by commit sha; the deploy job only runs git:from-image. Removes the second build in every repo.
- [ ] Find why a new sbo rev compiles the daemon cold when its dependencies did not change (cargo-chef cook layer missing the gha cache? check and deploy jobs using different cache scopes?). Read the build logs of run 47865392213.
- [ ] Publish the daemon image from the sbo repo on its own release, so mingo deploys a prebuilt image by rev and never compiles sbo.
- [ ] browserid-ng: see which checks dominate the 10 minutes (e2e, image builds) and whether they can run in parallel or be skipped by changed paths without weakening the gate (Dan to approve any check that would be skipped).
- [ ] Record before/after timings per repo.

Order (Dan, 2026-12-07): after the sign-in UX work (browserid-ng-zjyw), which is more urgent.

Do together with the staging setup (browserid-ng-poco): build once, deploy to staging, promote the same image.
