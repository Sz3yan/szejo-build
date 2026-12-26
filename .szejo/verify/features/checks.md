# Checks and tests

The repo's own gates: `make check` before push and `make gate` before merge (AGENTS.md). `szb check` runs each step of both and judges pytest against the PR's merge base, because this workspace lacks tools some tests need.

## Sub-features

- `check-lint` ruff check and ruff format on src and tests.
- `check-types` mypy and the strict ratchet (`.mypy-strict-baseline` never goes up).
- `check-pytest` the suite, with markers `docker` and `bot`.
- `check-hygiene` `scripts/hygiene`: no comments in Python, shell, JS, TS, Astro, CSS, YAML or JSONC (tool directives and type-only JSDoc pass; third-party files are listed in `.hygiene-allow`), no Python docstrings, no personal hosts or addresses, Python only under src/, tests/, scripts/, api/conformance/, examples/ and the drivers of .szejo/verify/ and .claude/skills/.
- `check-env` `.cursor/environment.json` matches `.szejo/environment.json`.
- `gate-smoke` `scripts/verify-smoke`: version, help, doctor, deploy without an id.
- `gate-protected` `scripts/gate-protected <base> HEAD` lists gate machinery the diff touches.
- `gate-full` `make gate`: gate-checks plus a gitleaks scan, stamped per commit.

## How to get to it (user POV)

- `make check`, `make gate`, `make verify-pr PR=<n>` in the repo.
- The pre-push hook runs `scripts/gate prepush`.

## Driving it with szb and curl

Preconditions:

- Worktree is committed (the gate refuses a dirty tree).

- **All steps.** Run `szb check origin/main` (or the stacked base). One line per step, then `verdict:`. Exit 1 only on `FAIL`.
- **Pytest base comparison.** Open `failing-new.txt` in the printed folder. It must be empty. `failing-head.txt` and `failing-base.txt` list what fails at each commit here.
- **Markers.** `-m docker` tests (test_deploy, test_server, test_sandbox_escape, test_sandbox_egress) error without a Docker daemon. A skipped test fails (tests/conftest.py). `-m bot` (test_bot_live) needs `SZEJO_BOT_URL`, `SZEJO_BOT_ISSUER`, `SZEJO_BOT_TOKEN`: `scripts/live-bot run pytest` starts a private throwaway bot and sets them, as `make check` and `make gate` do.
- **Tool-bound failures on main here.** gitleaks: test_gate, test_deploy, test_builder, test_previews, test_promote, test_history (47). sops or age: test_secrets, test_compose (9). Docker: the `-m docker` tests error until a daemon runs; `scripts/cloud-setup` starts one and builds the sandbox test images from Docker Hub images only (gcc:14, alpine:3.20.3, curlimages/curl), so no package mirror is needed.
- **Protected paths.** `protected` prints `WAITS-FOR-SY` with the paths when the diff touches gate machinery or deletes a test.
- **Full gate.** Only with `gitleaks` on `PATH` and `docker info` working: `szb check` runs `scripts/gate run`, which stamps `.git/local-gate-pass`. Then `make verify-pr PR=<n>` reruns it in a clean clone with the gate from main.

## Gotchas

- `make check` straight from the shell fails here on mypy (`import-untyped`, types-jsonschema missing) and on about 90 tests (`No module named szejo`). Use `szb check` or `eval "$(szb env)"` first.
- A new test that fails at head is a `FAIL` even if it is about Docker. Mark it `@pytest.mark.docker`; a skip fails too.
- `make gate` downloads gitleaks into `~/.local/bin`. That is an install; do not run it in a workspace where installs are not allowed.
- `tests/test_agent_text.py` limits `.claude/` to `settings.json`, keeps `CLAUDE.md` to the single line `@AGENTS.md`, and keeps AGENTS.md under 3000 bytes.
