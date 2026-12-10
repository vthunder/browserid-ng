---
# browserid-ng-n610
title: Browser run of the gmail and Workspace sign-in paths on staging (Dan)
status: todo
type: task
priority: low
created_at: 2026-12-10T06:54:31Z
updated_at: 2026-12-10T06:54:31Z
---

Carried over from wmcl when it closed (2026-12-10). The Google client is on staging (sandmill-infra bin/set-google-oidc.sh). Run in a browser on id-staging.dsp.fyi: a gmail address through Google sign-in; a Workspace address through Google and through 'Email me a code instead'; password reset from a fresh Google sign-in. None of these has been exercised in a browser: local has no Google client.
