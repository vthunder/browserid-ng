---
# browserid-ng-jvgr
title: Tests that need CI's DNS switch fail under plain cargo test; the npm drift gate is red
status: completed
type: bug
created_at: 2026-12-19T11:40:47Z
updated_at: 2026-12-19T11:40:47Z
---

Met while working on 6hgn.

- [x] registry_api_test asked real DNS about gmail.com and example.com: its broker now sets the offline switch itself, as managed_agents_e2e_test does
- [x] dns_fetcher_test expected a hard reject for a missing domain on the network; a reachable attester proves the denial. It accepts either, never insecure
- [x] rc / sdk drift gate: sdk/agent/README.md changed at 2.1.0 (51ad3be). @browserid-ng/agent 2.1.1, README only

## Summary of Changes

The workspace passes with and without BROWSERID_INSECURE_OFFLINE_DNS_FOR_TESTS. The agent package is bumped so the gate passes and the release can stage again.
