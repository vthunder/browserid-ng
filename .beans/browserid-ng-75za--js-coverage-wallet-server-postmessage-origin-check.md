---
# browserid-ng-75za
title: 'JS coverage: wallet server, postMessage origin checks, mcp-demo'
status: todo
type: task
priority: low
created_at: 2026-12-04T17:03:56Z
updated_at: 2026-12-04T17:03:56Z
parent: browserid-ng-z4aa
---

- [ ] `sdk/wallet/server.mjs` is published on npm, stores plaintext keys in `~/.browserid`, has no tests
- [ ] postMessage origin checks in broker static JS (`include.js`, `winchan.js`, `idp-device-authorize.js`, `keystore.js`) are only e2e-covered, and the one origin test is skipped (`primary-idp.spec.ts:656`, with 12 others in that file)
- [ ] `mcp-demo` (deployed) has no tests
- [ ] Electron wallet `bootstrap.js`, `registry.js`

Source: the 2026-12-03 cross-repo test review (static reading only; nothing was run, line numbers are as of that date). Confirm each gap in the code before writing tests.
