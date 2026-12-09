# browserid-ng — standard targets (same vocabulary in mingo, sbo, browserid-bsky):
#
#   make build            compile the whole workspace
#   make test             run the Rust + SDK test suites
#   make release-check    everything CI runs plus the e2e on a fresh broker; required before a submission or deploy
#   make audit            cargo-audit + npm audit + pip-audit + gitleaks (CI: supply-chain.yml)
#   make fuzz-smoke       run every cargo-fuzz target for FUZZ_SECS (default 60) — see fuzz/README.md
#   make fuzz-smoke-install  (dev box) install the weekly launchd agent org.sandmill.fuzz-smoke
#   make push             push HEAD to origin (on main: runs the checks, then stages)
#   make watch            watch CI runs for HEAD until they all finish
#   make deploy           push + watch
#   make promote-plan     list what a promote would change in production
#   make staging-wipe     empty the staging broker's database and restart it
#   make promote          deploy what is staged to production (APPS=broker,www to pick)
#   make release-<app>    fallback by hand: broker | www | wallet | mcp-demo | python-mcp-demo | guestbook
#
# Release model (.github/workflows/release.yml, promote.yml): a push to main
# runs every check, then builds each changed app's image and tags it
# :staging; the broker also goes to the staging broker (id-staging.dsp.fyi).
# Production changes only on `make promote`, which deploys the staged images
# by digest without rebuilding. `release-<app>` is the manual fallback via
# the mini-ops key for an already-built image. `git:from-image` exits 1 on an
# unchanged image digest ("No changes detected"), so those targets tolerate it.

SHA  := $(shell git rev-parse HEAD)
HOST ?= dokku@browserid.me
SSH  := ssh -i $(HOME)/.ssh/mini-ops -o StrictHostKeyChecking=accept-new
REG  := ghcr.io/vthunder/browserid-ng

.PHONY: release-check build test audit fuzz-smoke fuzz-smoke-install push watch release deploy promote promote-plan staging-wipe publish-status \
        release-broker release-www release-wallet release-mcp-demo \
        release-python-mcp-demo release-guestbook

build:
	cargo build --workspace

test:
	cargo test --workspace

release-check:
	scripts/release-check.sh

# Same script and ignore lists as .github/workflows/supply-chain.yml.
audit:
	scripts/supply-chain-audit.sh

# Needs nightly + cargo-fuzz; standalone workspace under fuzz/ (not built by
# `make build`/CI/Docker). On the dev box: ssh localtest 'make fuzz-smoke'.
fuzz-smoke:
	scripts/fuzz-smoke.sh

# Dev-box only (audit 2026-11 Q29): weekly fuzz-smoke via launchd, Sundays
# 13:00, through `ssh localtest`, log /tmp/fuzz-smoke.log. Re-run after
# editing scripts/launchd/org.sandmill.fuzz-smoke.plist. Check with
# `launchctl list | grep fuzz` (from a login/ssh shell; a sandboxed shell
# lists only its own session, use `launchctl print gui/$$(id -u)/...`);
# kick one off now with
# `launchctl kickstart gui/$$(id -u)/org.sandmill.fuzz-smoke`.
FUZZ_PLIST = org.sandmill.fuzz-smoke.plist
fuzz-smoke-install:
	cp scripts/launchd/$(FUZZ_PLIST) $(HOME)/Library/LaunchAgents/$(FUZZ_PLIST)
	-launchctl bootout gui/$$(id -u)/org.sandmill.fuzz-smoke 2>/dev/null
	launchctl bootstrap gui/$$(id -u) $(HOME)/Library/LaunchAgents/$(FUZZ_PLIST)
	launchctl print gui/$$(id -u)/org.sandmill.fuzz-smoke | head -3

# Publish-state oracle for the SDK packages: local vs registry version, plus a
# content diff when versions match (catches "changed code, same version").
publish-status:
	node scripts/publish-status.mjs

push:
	git push origin HEAD

# gh's --commit filter needs the FULL sha — a short sha silently matches nothing.
watch:
	@echo "Watching CI for $(SHA)…"
	@# Runs take a few seconds to register after a push — wait for them to
	@# APPEAR before waiting for them to finish, or this exits instantly.
	@until gh run list --commit $(SHA) --json status -q '.[].status' | grep -q .; do sleep 5; done
	@while gh run list --commit $(SHA) --json status -q '.[].status' \
	    | grep -qE 'in_progress|queued|requested|waiting'; do sleep 15; done
	@gh run list --commit $(SHA)

# app-on-dokku ← image-on-ghcr
release-broker:          ; -$(SSH) $(HOST) git:from-image id               $(REG)/broker:$(SHA)
release-www:             ; -$(SSH) $(HOST) git:from-image www              $(REG)/www:$(SHA)
release-wallet:          ; -$(SSH) $(HOST) git:from-image browserid-wallet $(REG)/wallet:$(SHA)
release-mcp-demo:        ; -$(SSH) $(HOST) git:from-image mcp-demo         $(REG)/mcp-demo:$(SHA)
release-python-mcp-demo: ; -$(SSH) $(HOST) git:from-image python-mcp-demo  $(REG)/python-mcp-demo:$(SHA)
release-guestbook:       ; -$(SSH) $(HOST) git:from-image guestbook-mcp    $(REG)/guestbook-mcp:$(SHA)

release: release-broker release-www release-wallet release-mcp-demo release-python-mcp-demo release-guestbook

deploy: push watch

APPS ?= all
# Empty the STAGING broker's database (id-staging.dsp.fyi): every staging
# account, login key and warrant goes, and the broker restarts on a new one.
# Production is a different host and app; this cannot reach it. mingo-staging
# keeps its own data, so its accounts then point at broker accounts that are
# gone. Browsers keep their own state too: clear site data for the staging
# site, or the old login key and "password used here" note linger.
STAGING_HOST ?= dokku@sandmill.org
staging-wipe:
	$(SSH) $(STAGING_HOST) "enter id-staging web sh -c 'rm -f /data/browserid.db /data/browserid.db-shm /data/browserid.db-wal'"
	$(SSH) $(STAGING_HOST) ps:restart id-staging >/dev/null
	@curl -fsS -o /dev/null https://id-staging.dsp.fyi/.well-known/browserid && echo "staging broker is up on an empty database"

promote-plan:
	@scripts/promote-plan.sh $(APPS)

promote:
	gh workflow run promote.yml --ref main -f apps=$(APPS)
	@sleep 8; gh run watch $$(gh run list --workflow promote.yml --limit 1 --json databaseId -q '.[0].databaseId') --exit-status
