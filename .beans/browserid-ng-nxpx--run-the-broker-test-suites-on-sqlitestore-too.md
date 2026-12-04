---
# browserid-ng-nxpx
title: Run the broker test suites on SqliteStore too
status: todo
type: task
created_at: 2026-12-04T17:03:56Z
updated_at: 2026-12-04T17:03:56Z
parent: browserid-ng-z4aa
---

`store/sqlite.rs` is 4.6k lines; only ~37 of `UserStore`'s 123 methods are tested directly. `tests/common/mod.rs` only builds `InMemoryUserStore` (see memory: sqlite-only constraints bit prod 2026-08-14).

- [ ] make the shared harness generic over the store
- [ ] run the authz and session suites on both stores in CI

Source: the 2026-12-03 cross-repo test review (static reading only; nothing was run, line numbers are as of that date). Confirm each gap in the code before writing tests.
