---
# browserid-ng-wj5t
title: 'e2e connection-sharing: gate fixture on fixed port 43510 flakes with EADDRINUSE'
status: completed
type: bug
tags:
    - browserid-ng
created_at: 2026-11-13T18:45:39Z
updated_at: 2026-12-03T12:00:00Z
---

Failed the merge-time rc / broker image + e2e for c66a1fb3 (PR #7, 2026-11-13; run 43482860089): gate-server.mjs listen EADDRINUSE :::43510, 130 other tests passed, same sha green on the mirror and locally. e2e-tests/tests/connection-sharing.spec.ts hard-codes GATE_PORT 43510 / ADMIN 43511 / CATCHER 43513.

## Todo
- [x] Listen on port 0 and report the bound port (gate prints READY <port>), or pick free ports in the spec
- [x] Same audit for other fixed ports in e2e-tests/ (and the sdk/wallet-service node tests)
- [x] Next approval batch (test code: normal route) — moot: approval batches retired 2026-12-01; ships on branch fix/flaky-tests

## Summary of Changes

Every test listener that sat on a fixed port inside Linux's ephemeral range (32768-60999) now binds port 0 and reads the OS-assigned port back:

- `e2e-tests/fixtures/gate-server.mjs`: both listeners bind 0; the gate's resource URL needs its port before `createGateService`, so a front server binds first and serves the service's request handler. Prints `READY <gatePort> <adminPort>`; CLI is now `gate-server.mjs <broker> <ownerEmail>`.
- `e2e-tests/tests/connection-sharing.spec.ts`: parses the READY line; the redirect catcher binds 0.
- `sdk/gate/test/*` (gate, policy, admin, multimount, roles, lifecycle, local-grants, audit_2026_11_ws4): new `test/fixtures/ports.mjs` (`listenEphemeral`, `serveThrough`, `localOrigin`). Mock brokers bind 0 at module load; single gates are served through a pre-bound front server; gateways start on port 0 with an `ensureFunnel` stand-in, so the origin is the bound port.
- `sdk/mcp-auth/test/{authcode-integration,connection-lane}`: mock broker binds 0.
- `wallet-service/test/{oauth,mcp,audit_2026_11_ws4}`: a front server binds 0 before the service module reads `PORT`, then serves the service's handler.

Remaining fixed numbers above 32768 in tests are not listeners (e.g. tunnel.test's 55555 is a value inside mocked `tailscale serve` JSON).
