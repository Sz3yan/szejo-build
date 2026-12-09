@AGENTS.md

## Local gate

There is no GitHub CI. The gate is the CI: it runs in your session.

- `make hooks` once per clone. It installs a pre-push hook that runs `make gate`.
- `make gate`: ruff, pytest, check-environment and a gitleaks scan. No Docker means `tests/test_sandbox_egress.py` is skipped and reported "inconclusive (cloud)".
- `make ship`: runs the gate, pushes the branch, finds its open PR, marks it ready for review and squash-merges it. sy approved this on 8 Dec 2026: a green gate is the only check. `make ship PR=<n>` names the PR; with no PR open it pushes and stops.
- `make merge PR=<number>` does the same for a PR already pushed. It refuses unless this checkout passed the gate at exactly the PR head (the stamp binds the commit and the gate files), or `local-gate` is success on it.
- `make gate-status` posts the `local-gate` status. Cloud sessions cannot write statuses (the proxy refuses), so it records the pass locally and says so.
- `make verify-smoke` is part of the gate: it drives the real `szejo` CLI and requires the failing paths to fail.
- `make verify-pr PR=<n>` is the independent check, and `make ship` and `make merge` run it before merging: a clean clone of the pushed PR head, the gate scripts and Makefile taken from the default branch (not the PR), a hash-locked venv from `requirements.lock`, then the full gate. A PR that changes the gate machinery, the `[tool.ruff]`, `[tool.mypy]` or `[tool.pytest]` config, or deletes a test stops with exit 3 and stays a draft until sy merges it on GitHub. There is no override flag; agents never merge these. The `verifier` subagent (`.claude/agents/verifier.md`) is the read-only reviewer for the diff.
- Never bypass the hook, edit `.gitleaksignore` to hide a real hit, or post the status by hand.

## pstack

`.claude/settings.json` enables the pstack port of Lauren Tan's skills (pinned to a commit). Its skills run only when named: start work with `/pstack:poteto-mode`, prove with `/verify-szejo-build` and `/pstack:principle-prove-it-works`, model stateful changes with `/pstack:statechart`, re-check the verification with `/pstack:maintain-verification-skill`.

## Commands

- `make check`: the older full check. Without Docker it ends with the 11 egress errors.
- `make types`: mypy plus `scripts/mypy-ratchet`, which keeps the `--strict` error count per file and code from rising (`--update` after lowering it). Both run in the gate.
- `requirements.lock` is the hash-pinned lockfile (`uv pip compile pyproject.toml --extra dev --generate-hashes --python-version 3.12 -o requirements.lock`). A `PostToolUse` hook, `scripts/edit-check`, runs ruff and mypy on each Python file an agent edits.
- `szejo --help`: run the changed surface through the real CLI.

## Cloud environment

- The setup script ran `pip install -e '.[dev]'` and installed sops 3.13.3 and age.
- `tests/test_sandbox_policy.py` pins the `docker run` hardening argv without a daemon, and `require_hardening` refuses any argv that loses a flag or gains a weakening one before it reaches Docker. Docker-backed tests stay Mac-only.
- No Docker daemon. Tests marked `docker` and `tests/test_sandbox_egress.py` error. Report them as "inconclusive (cloud)". Never skip or delete them.
- This repo is public. No real hostnames, IPs, secrets or private repo names. Use `example.com`.

## Keep

- No code comments.
- `.szejo/environment.json`, `make environment` and `make check-environment` must keep working.
- Never push to main, never force-push. Merge only through `make ship` or `make merge` after the local gate passes.

## Shared szejo API

atlas, bot and build speak one contract, `szejo.api/v1`. There is no separate api repository.
- Home: Sz3yan/szejo-build, folder `api/` (OpenAPI + JSON Schemas). If `api/` does not exist yet, do not invent it here: say so in the PR.
- Contract changes go first, in szejo-build, in their own PR. This repo follows.
- Never invent an endpoint, field or audit event name that is not in the contract.
- Request headers are never identity. Audit event names are the same in all three repos.
- This repo owns: the contract itself (`api/`), plus sandbox, secrets and discovery. It is the only repo allowed to define `szejo.api/v1`.

## Needs the Mac

- [ ] `make check` in full: the sandbox egress tests and any `docker` test need a Docker daemon.
- [ ] `szejo up`, `szejo down`, `szejo status` and `szejod` against a real compose stack.
- [ ] `scripts/nightly` once, then install `scripts/nightly.plist.example` (copy, edit the two paths, `launchctl bootstrap`). It runs the Docker and egress tests, the gate and a compose render, and writes `reports/nightly-<time>.txt`. sy installs it; agents never do.
- [ ] A real age key and `szejo secrets edit` on a real file.
