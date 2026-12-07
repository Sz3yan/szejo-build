@AGENTS.md

## Commands

- `make check`: ruff check, ruff format --check, pytest, check-environment.
- `szejo --help`: run the changed surface through the real CLI.

## Cloud environment

- The setup script ran `pip install -e '.[dev]'` and installed sops 3.13.3 and age.
- No Docker daemon. Tests marked `docker` and `tests/test_sandbox_egress.py` error. Report them as "inconclusive (cloud)". Never skip or delete them.
- This repo is public. No real hostnames, IPs, secrets or private repo names. Use `example.com`.

## Keep

- No code comments.
- `.szejo/environment.json`, `make environment` and `make check-environment` must keep working.
- Never push to main, never force-push, never merge.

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
- [ ] A real age key and `szejo secrets edit` on a real file.
