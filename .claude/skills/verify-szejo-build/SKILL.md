---
name: verify-szejo-build
description: Prove szejo-build CLI and merge-gate changes by installing the package, running make check, and driving szejo through its real console entry points.
---

# Verify szejo-build

Primary surface: the `szejo` CLI. Merge gate: `make check`.

## Launch

From the repo root:

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
```

There is no long-running server for the skeleton. Each drive is a fresh `szejo` process. The daemon stub is the only process that waits; start it only when verifying SIGTERM behavior.

Teardown: deactivate the venv if you activated one. Do not delete proof artifacts under `/tmp/verify-szejo-build/`.

## Doctor

Read-only readiness:

```bash
szejo --version
szejo --help
test -f .szejo/environment.json
make check-environment
```

Require: version prints `szejo 0.1.0` (or the current package version), help lists `up`/`down`/`status`, stub groups, and `secrets`, `sops`/`age` on `PATH`, and `make check-environment` exits 0.

## Drive

Prefer the installed console script on `PATH` after `pip install -e '.[dev]'`. Fallback: `python -m szejo`.

Capture command, stdout, stderr, and exit code for every drive. Store under `/tmp/verify-szejo-build/<run-id>/`.

## Evidence

- Gate proof: full `make check` transcript with exit code 0.
- CLI proof: help, version, and at least one stub (`szejo doctor`) showing `not implemented yet` and exit code 1.
- Sandbox proof when Docker is available: create, exec (non-root + read-only root), interrupt, ls, reap, down twice, `docker inspect` hardening, audit JSONL lines; escape suite under `tests/test_sandbox_escape.py` and egress suite under `tests/test_sandbox_egress.py` run (not skipped).
- Secrets proof: `szejo secrets init` twice (second no-op, no private key printed); `szejo secrets check` with the fixture key; a failing check when plaintext `.szejo/secrets.json` is force-tracked or decrypt fails.
- Up proof when Docker is available: `szejo up` with the fixture key, healthy `szejo status`, idempotent second `up`, no plaintext dummy value on disk from `up`, wrong-key `up` fails closed, `szejo down` twice exits 0.
- Discovery proof: stub from repo root succeeds discovery (stub message, not "no .szejo/"); stub from a temp dir without `.szejo/` prints the discovery error.
- Compose proof when Docker is available: `docker compose -f szejo-build.docker-compose.yaml config` exits 0.
- Ignore proof: `git status --ignored` shows a temp `.szejo/secrets.json` (and other non-example `.szejo/*.json`) as ignored.

Proof standards: exercise the real CLI entry points, not imported helpers alone. Keep artifacts after cleanup.

## Smoke and gate

`make verify-smoke` runs the version, help, doctor, deploy-without-an-id and discovery-error drives and is part of `make gate`. Gate proof is the `make gate` transcript ending `gate: passed`; the Docker-only proofs above stay "inconclusive (cloud)" without a daemon.

## Stateful changes

For sandbox lifecycle (create, exec, interrupt, reap, down twice), `szejo up`/`down` idempotence or secrets init, model the states with `/pstack:statechart` (TLA+ via TLC, needs Java and mise) before editing: rules such as a reaped sandbox is never exec-able and a second `down` is a no-op. Replay any counterexample against the real CLI. If TLC cannot install in the cloud, report "inconclusive (cloud)".

## Cleanup

Kill only daemon processes you started (by PID). Leave `/tmp/verify-szejo-build/` evidence in place. Remove any temporary non-example `.szejo/*.json` you created for ignore checks.

## Helpers

None yet. Use shell redirects into `/tmp/verify-szejo-build/<run-id>/`.

## Feature map

See [features/README.md](features/README.md).
