# Verify szejo-build

szejo-build has three surfaces. The `szejo` CLI is what sy types on the box. `szejod` serves the build routes of `api/openapi.json` over HTTP to bot, Atlas and the console, behind Mainframe tokens. The contract file itself is read by every SZEJO service. Most PRs change szejod or the contract, so the HTTP drive is the primary one.

Any agent harness, or a person, runs the same commands: nothing here depends on a vendor's skill loader. `.szejo/bin/szejo check [base]` checks the environment file and then runs `szb check`.

Everything goes through `szb`, the helper next to this file. Run it from inside the worktree you are verifying, or set `SZB_REPO=<worktree>`. It writes under `/tmp/verify-szejo-build/` (override with `SZB_RUNS`).

```bash
szb=.szejo/verify/szb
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

## What a cloud session can run

- Run `scripts/cloud-setup` first. It is safe to rerun. It installs sops and age (pinned, checksummed), builds `.venv` from `requirements.lock`, starts Docker, pulls the images the tests use and prebuilds the two sandbox test images. `make gate` fetches gitleaks itself. The script exits non-zero and names each part that is not ready.
- The two sandbox test images build from Docker Hub images only (gcc:14, alpine:3.20.3, curlimages/curl), so the sandbox tests run here once Docker is up.
- `-m bot` (test_bot_live) runs against a throwaway szejo-bot. `szb check` starts one itself with `scripts/live-bot` from a szejo-bot checkout (`SZB_BOT_CHECKOUT`, or `../szejo-bot` next to this repo) and stops it after; without one it reports `FAIL`. `make check` and `make gate` start their own private bot the same way (`scripts/live-bot run`, `SZEJO_BOT_CHECKOUT`). In a cloud session, attach szejo-bot and clone it first. By hand: `scripts/live-bot up <its checkout>`, `. /tmp/szejo-live-bot/bot.env`, then `scripts/live-bot down`.
- Screenshots: `scripts/pr-shots <pr> name=url ...` takes phone and desktop pictures in Playwright's Docker image and posts them on the PR. `SHOT_DRY=1` saves them to `/tmp/pr-shots-out` and posts nothing. For the console, run `szb up`, `szb seed`, then pass a token as `SHOT_SESSION='{"szejo.token":"'"$(szb token --person build:read)"'"}'`; without it the page shows the sign-in line.

## Verified, and when a PR may auto-merge

`szb check` also writes `verdict.json` in its `check-*` folder through `scripts/verdict`: schema `szejo.verdict` with `kind` `verify`, with the full head and base shas, each step's result, the skipped count, the probe counts, the merge class and one verdict (`VERIFIED`, `VERIFIED-HERE-PARTIAL`, `FAILED` or `WAITS-FOR-SY`). A `verify` verdict is evidence only: `scripts/verdict read <path>` never calls it mergeable. Only the `kind` `gate` verdict `make gate` writes can be, and only with the `gate-checks`, `secrets` and `probes` steps all passed and more than 0 probes. An uncommitted tree is at best `VERIFIED-HERE-PARTIAL`. A run with skipped tests writes no `verdict.json` and is `FAILED`.

`szb check` ends with one verdict: `VERIFIED` (every step passed), `VERIFIED-HERE-PARTIAL` (no failure, but a step could only partly run here), or `FAILED` (which includes any skipped test), plus `WAITS-FOR-SY` when `scripts/gate-protected` or `scripts/merge-class` flags the diff.

A szejo-build PR may auto-merge only when all of these hold:

1. `make gate` passed at the PR head and `make verify-pr PR=<n>` passed, on a host with Docker and gitleaks. A cloud session counts once `scripts/cloud-setup` reports ready; until then it reaches `VERIFIED-HERE-PARTIAL` at best, which means ready for sy, not mergeable.
2. `szb check` shows no failure that the base does not have.
3. Every feature file the diff touches had its journeys run, with evidence linked from the PR.
4. The diff touches none of the always-wait paths below.

Always waits for sy, whatever the checks say. `szb check` lists these as `WAITS-FOR-SY`: anything `scripts/gate-protected` flags (gate scripts, `Makefile`, `.githooks/`, `.claude/settings.json`, `.gitleaksignore`, pyproject's ruff, mypy or pytest sections, a deleted test); `api/openapi.json` and `api/schemas/` (bot and Atlas read the same contract); `src/szejo/auth.py`, `audit.py`, `gate.py`, `promote.py`, `release_key.py`, `secrets.py`, `hostconfig.py`; a changed existing test; `.szejo/verify/`; any other path `.szejo/merge-class.json` lists as sy-only. The reviewer adds by judgment anything else that changes who may call a route, what is approved or audited, or which address szejod or the router binds.
