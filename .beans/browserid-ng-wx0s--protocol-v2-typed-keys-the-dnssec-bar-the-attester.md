---
# browserid-ng-wx0s
title: 'Protocol v2: typed keys, the DNSSEC bar, the attester'
status: in-progress
type: epic
priority: normal
created_at: 2026-12-06T21:30:24Z
updated_at: 2026-12-07T08:10:17Z
---

Build plan: docs/plans/2026-12-06-key-agility-build-plan.md. Design: docs/plans/2026-12-06-key-agility-and-attester-design-sketch.md. Specs: docs/specs/browserid-ng-protocol-v2-patch.md, sbo specs/proposals/typed-keys-and-attester.md (sbo-npn3). Supersedes the reminders hd63 and 1k25.

Draft until Dan has reviewed the specs and the plan. Child beans per stage are not created yet.

- [ ] Stage 0: spikes (ML-DSA end to end, RSA-PSS from the browser, algorithm 18 DNSSEC answer, real sizes)
- [ ] Stage 1: attester
- [ ] Stage 2: browserid-ng
- [ ] Stage 3: sbo
- [ ] Stage 4: mingo, browserid-pay, browserid-bsky
- [ ] Stage 5: rehearsal and cutover

## State 2026-12-07 (after Dan's go-ahead)

- v2 branches pushed in all five repos; sbo, mingo, pay and bsky pin browserid-ng 1a309f9 and sbo 91527dc by git revision.
- Attester live at attester.browserid.me (see 73rb). Its address and key are built into browserid-dnssec and in spec Appendix B.
- Rehearsal broker: id.dsp.fyi on the hobby host (sandmill-infra apps/hobby/id-v2.conf, image tag v2 from the v2-image workflow). Waiting on Dan to publish `_browserid.id.dsp.fyi` TXT.
- Next: once the record is live, run the stage 5 rehearsal (sign-in, a post, a key rotation) against it.
