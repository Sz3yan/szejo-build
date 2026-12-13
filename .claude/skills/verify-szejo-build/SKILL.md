---
name: verify-szejo-build
description: Verify szejo-build (the szejo CLI, the szejod HTTP daemon and the szejo.api/v1 contract) the way a user and a client do. Use before opening or merging a szejo-build PR, after any change to src/, api/ or tests/, or when asked whether a build change works or may auto-merge.
---

# Verify szejo-build

szejo-build has three surfaces. The `szejo` CLI is what sy types on the box. `szejod` serves the build routes of `api/openapi.json` over HTTP to bot, Atlas and the console, behind Mainframe tokens. The contract file itself is read by every SZEJO service. Most PRs change szejod or the contract, so the HTTP drive is the primary one.

Everything goes through `szb`, the helper next to this file. Run it from inside the worktree you are verifying, or set `SZB_REPO=<worktree>`. It writes under `/tmp/verify-szejo-build/` (override with `SZB_RUNS`).

```bash
szb=.claude/skills/verify-szejo-build/szb
$szb check origin/main          # every make check step, pytest against the base, gate status
$szb up pr                      # stub Mainframe + szejod on free loopback ports
$szb doctor pr                  # is that instance ours, alive and healthy
. /tmp/verify-szejo-build/pr/run.env   # SZB_URL, SZB_HOST, SZB_EVIDENCE
curl -s -H "Authorization: Bearer $($szb token build:doctor)" "$SZB_URL/v1/build/doctor"
$szb down pr                    # stop both, keep evidence
```

## Launch

- `szb check [base]` needs nothing running. It builds the environment the repo expects without installing anything: `PYTHONPATH=src` (szejo is not pip-installed here), `bin/` on `PATH` (for `szejo` in `scripts/verify-smoke`), and a shim in `/tmp/szb-shim` so `python3 -m ruff` runs the `ruff` binary when ruff is not a Python module. `eval "$(szb env)"` gives you the same environment by hand.
- `szb up <name>` makes a scratch host dir (`.szejo/schemas` copied from the repo, a `bot.json` pointing at the stub), serves the fixture JWKS and an empty revocation list from `python3 -m http.server`, and starts `python3 -m szejo.daemon --port <free>` in that dir with this tree's `src/`. Ready means `GET /v1/build/health` answered 200; it prints the URL. The stub is `tests/mainframe_fixture.py`'s published test key, issuer `https://mainframe.example.com`, so tokens from `szb token` verify and nothing real does.
- `szb seed <name>` adds one app, `shop`, to the run's host dir: a live and a kept release, three branches (ready with a healthy preview, waiting, refused by the secret scan), build logs and two metrics samples. Console journeys need it.
- The `szejo` CLI needs no launch. Each journey runs in its own `mktemp -d` host dir so it never reads the repo's own `.szejo/`.

## Doctor

`szb doctor <name>` checks: both pids alive, `szejod.out` says it listens on the URL in `run.env`, health answers with `Server: szejod`, which tree and commit the run serves, and that the run's audit chain verifies. Run it first whenever a curl surprises you. Never drive a szejod you did not start with `szb up`; port 8470 may be someone's real daemon.

## Drive

Pick the feature file from [features/README.md](features/README.md) for what the diff touches and run every journey it lists. Tokens: `szb token <scope>...` mints a machine token, `--person` a person token, `--step-up` adds a fresh `step_up_at` (needed with `--person` for `build:approve`).

## Evidence

Put proof in `$SZB_EVIDENCE` (or the `check-*` folder `szb check` prints): the exact command, status code, body, and the audit event it wrote (`X-Szejo-Audit-Event` header, then `szejo audit tail` in `$SZB_HOST`). A route that changes state is proven by reading the state back through a second route or the audit chain, not by its own 200. `szb down` copies `audit.json` and the daemon logs into evidence. Long logs go in a PR comment; the PR body links to it.

## Cleanup

`szb down <name>` stops the two processes it started (by pid, then waits), copies evidence, and deletes the scratch host and stub dirs. Evidence stays in `/tmp/verify-szejo-build/<name>/evidence/` and `check-*/`. After a failed `szb up`, still run `szb down <name>`.

## What this workspace cannot run

- No Docker daemon, no `gitleaks`, no `sops`. 67 tests fail on main for those reasons alone (gitleaks 47, sops and age 9, Docker 11) and 21 skip. `szb check` runs pytest on the PR head and on its merge base and fails only on a test that fails at head and not at base. Report the rest as inconclusive here, never as passed.
- `types-jsonschema` is not installed, so mypy reports `import-untyped` for jsonschema. `szb check` reruns mypy without that code and marks mypy and the ratchet PARTIAL.
- `make gate` downloads gitleaks, and installs are not allowed here, so the gate is INCONCLUSIVE. `make gate`, `make verify-pr PR=<n>` and the Docker journeys (build, preview, promote, rollback, sandboxes) run only on a host with Docker and gitleaks.
- No browser. Console pages are proven by served HTML, curl and node running the page's own `view()`, not screenshots.

## Verified, and when a PR may auto-merge

`szb check` ends with one verdict: `VERIFIED` (every step passed), `VERIFIED-HERE-PARTIAL` (no failure, but a step could only partly run here), or `FAILED`, plus `WAITS-FOR-SY` when `scripts/gate-protected` flags the diff.

A szejo-build PR may auto-merge only when all of these hold:

1. `make gate` passed at the PR head and `make verify-pr PR=<n>` passed, on a host with Docker and gitleaks. A cloud run can reach `VERIFIED-HERE-PARTIAL` at best, which means ready for sy, not mergeable.
2. `szb check` shows no failure that the base does not have.
3. Every feature file the diff touches had its journeys run, with evidence linked from the PR.
4. The diff touches none of the always-wait paths below.

Always waits for sy, whatever the checks say. `szb check` lists these as `WAITS-FOR-SY`: anything `scripts/gate-protected` flags (gate scripts, `Makefile`, `.githooks/`, `.claude/settings.json`, `.gitleaksignore`, pyproject's ruff, mypy or pytest sections, a deleted test); `api/openapi.json` and `api/schemas/` (bot and Atlas read the same contract); `src/szejo/auth.py`, `audit.py`, `gate.py`, `promote.py`, `release_key.py`, `secrets.py`, `hostconfig.py`; a changed existing test; this skill. The reviewer adds by judgment anything else that changes who may call a route, what is approved or audited, or which address szejod or the router binds.
