---
# browserid-ng-44uj
title: 'Bring untested suites into CI: fuzz build, guestbook-mcp, github-mcp, wallet'
status: todo
type: task
created_at: 2026-12-04T17:03:56Z
updated_at: 2026-12-04T17:03:56Z
parent: browserid-ng-z4aa
---

- [ ] build the 7 `fuzz/` targets in CI (today only the weekly launchd `make fuzz-smoke` on the dev box, so they can stop compiling unnoticed)
- [ ] run `guestbook-mcp`, `github-mcp` and `sdk/wallet/test` in the `sdk` job (`wallet`'s `npm test` runs `src/test-ceremony.mjs`, not `test/`)
- [ ] fix the stale `#[ignore]` header comments in `authz_matrix_test.rs` and `audit_2026_11_ws4.rs`

Source: the 2026-12-03 cross-repo test review (static reading only; nothing was run, line numbers are as of that date). Confirm each gap in the code before writing tests.
