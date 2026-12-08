---
# browserid-ng-kih7
title: Publish from release is refused by npm/PyPI; status script cannot read npm 12 pack output
status: completed
type: bug
created_at: 2026-12-08T07:18:34Z
updated_at: 2026-12-08T07:18:34Z
---

Same two faults as browserid-bsky (bean browserid-bsky-9fr9). Since the 2026-12-01 release gating, publish.yml ran as a job of release.yml; the registries check the trusted publisher (publish.yml) against the workflow that started the run, so it would be refused. No SDK bump had gone through a release since; the v2 SDK publishes went by manual dispatch. Separately the publish job pins npm 12, whose `npm pack --json` prints an object, not an array, so the status check errored without failing the run.

## Summary of Changes

- publish.yml triggers on workflow_run of a successful release on main (plus workflow_dispatch), checks out the released commit, and is no longer a job of release.yml.
- scripts/publish-status.mjs reads both pack output shapes; the npm publish step runs with --strict.

Not yet proven with a real publish: every package matches the registry now, so the next SDK version bump is the real test (npm and PyPI).
