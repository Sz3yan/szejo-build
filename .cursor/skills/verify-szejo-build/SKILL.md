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

Require: version prints `szejo 0.1.0` (or the current package version), help lists stub groups, and `make check-environment` exits 0.

## Drive

Prefer the installed console script on `PATH` after `pip install -e '.[dev]'`. Fallback: `python -m szejo`.

Capture command, stdout, stderr, and exit code for every drive. Store under `/tmp/verify-szejo-build/<run-id>/`.

## Evidence

- Gate proof: full `make check` transcript with exit code 0.
- CLI proof: help, version, and at least one stub (`szejo up`) showing `not implemented yet` and exit code 1.
- Discovery proof: stub from repo root succeeds discovery (stub message, not "no .szejo/"); stub from a temp dir without `.szejo/` prints the discovery error.
- Compose proof when Docker is available: `docker compose -f szejo-build.docker-compose.yaml config` exits 0.
- Ignore proof: `git status --ignored` shows a temp `.szejo/*.json` (non-example) as ignored.

Proof standards: exercise the real CLI entry points, not imported helpers alone. Keep artifacts after cleanup.

## Cleanup

Kill only daemon processes you started (by PID). Leave `/tmp/verify-szejo-build/` evidence in place. Remove any temporary non-example `.szejo/*.json` you created for ignore checks.

## Helpers

None yet. Use shell redirects into `/tmp/verify-szejo-build/<run-id>/`.

## Feature map

See [features/README.md](features/README.md).
