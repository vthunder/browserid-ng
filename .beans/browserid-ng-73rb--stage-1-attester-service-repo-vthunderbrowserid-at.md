---
# browserid-ng-73rb
title: 'Stage 1: attester service (repo vthunder/browserid-attester)'
status: in-progress
type: feature
created_at: 2026-12-06T22:09:33Z
updated_at: 2026-12-06T22:09:33Z
parent: browserid-ng-wx0s
---

Build plan stage 1. Code lives in ~/src/browserid-attester; prover fork in ~/src/dnssec-prover (vthunder/dnssec-prover).

- [x] Create the public repos (attester, prover fork with algorithm 18)
- [x] Zone signer: positive TXT answers, RRSIG at most 7 days
- [ ] NSEC denials, and denial validation in the prover fork
- [ ] Checker: TCP reads from a configured list of network locations (the two existing hosts to start), agreement, DNSSEC chain required when the domain is signed
- [ ] Change handling: key statements, 72-hour denial, 30-day memory, immediate denial on disappearance, hold list
- [ ] Public append-only log
- [ ] Email notices to the remembered contact
- [ ] DNS service over TCP and TLS
- [ ] CI, release workflow, dokku app, sandmill-infra entry
- [ ] LICENSE file (MPL-2.0 text) in the attester repo
