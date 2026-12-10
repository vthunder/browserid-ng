---
# browserid-ng-73rb
title: 'Stage 1: attester service (repo vthunder/browserid-attester)'
status: completed
type: feature
priority: normal
created_at: 2026-12-06T22:09:33Z
updated_at: 2026-12-07T08:53:48Z
parent: browserid-ng-wx0s
---

Build plan stage 1. Code lives in ~/src/browserid-attester; prover fork in ~/src/dnssec-prover (vthunder/dnssec-prover).

- [x] Create the public repos (attester, prover fork with algorithm 18)
- [x] Zone signer: positive TXT answers, RRSIG at most 7 days
- [x] NSEC denials, and denial validation in the prover fork
- [x] Checker: TCP reads from a configured list of network locations (the two existing hosts to start), agreement, DNSSEC chain required when the domain is signed
- [x] Change handling: key statements, 72-hour denial, 30-day memory, immediate denial on disappearance, hold list
- [x] Public append-only log
- [x] Email notices to the remembered contact
- [x] DNS service over TCP and TLS
- [x] CI, dokku app, sandmill-infra entry: done 2026-12-07. The release workflow and a CI deploy key are not built (deploys are by hand): moved to browserid-ng-80cx
- [x] LICENSE file (MPL-2.0 text) in the attester repo

## State 2026-12-07

Code complete and pushed (vthunder/browserid-attester main, 58 tests, CI workflow, Dockerfile). Smoke-tested locally against real DNS: iterative lookups and signed denials work. Not yet seen live: a positive answer for a real v=browserid2 domain (none exists), DoT, SMTP, a probe on a second host.

Left, all needing Dan: dokku app + key generation + ports 53/853 + TLS cert for DoT, probe on the second host, sandmill-infra entry, release workflow. Implementation readings of the spec are listed in the repo README under "Choices the spec leaves open".

## Deployed 2026-12-07

- Attester at attester.browserid.me on the identity host: DNS over TCP on 5300 (53 is held by systemd-resolved on the host), DNS over TLS on 853, HTTPS for key and log. Key generated on the host (key tag 63056).
- Second network location: attester-probe.sandmill.org on the hobby host.
- Declared in sandmill-infra (apps/identity/attester.conf, apps/hobby/attester-probe.conf).
- Address and key built into browserid-dnssec and written to spec Appendix B.
- Not set up: notice email (no SMTP settings), a CI deploy key (deploys are by hand).

Port 853 (DNS over TLS) closed 2026-12-07 on Dan's call: unused, answers are signed. Spec §3.4 says TCP only. Deploy steps: sandmill-infra apps/identity/attester.conf.

## Summary of Changes

The attester is live at attester.browserid.me with a second network location at attester-probe.sandmill.org, declared in sandmill-infra, its address and key built into browserid-dnssec and in spec Appendix B. Not built: a release workflow (browserid-ng-80cx) and notice email (44l2). Closed 2026-12-10.
