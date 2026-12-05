# szejo-build

Infra and guardrails for any coding agent, on hardware you own, where only a human can push to production.

## Status

Python CLI with sops+age secrets bootstrap. Later PRs add `szejo up`, hardened sandboxes, and network commands. Out-of-scope deploy/OIDC/Vault surfaces stay stubbed.

## Setup

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
```

Requires `sops` 3.13.3 and `age` 1.2.1 on `PATH` (pinned in `.cursor/Dockerfile`).

## Secrets

```bash
szejo secrets init
szejo secrets check
szejo secrets decrypt --stdout .szejo/secrets.example.sops.json
```

Age key: `$SZEJO_AGE_KEY_FILE`, else `~/.config/sops/age/keys.txt`.
Plaintext `.szejo/secrets.json` is local-only (gitignored). Committed encrypted
example: `.szejo/secrets.example.sops.json` (test key under `tests/fixtures/`).
`.sops.yaml` only encrypts `*.example.sops.*`; real files use the local age
recipient via `szejo secrets edit`.

## Verify

```bash
make check
```

Also exercise the CLI:

```bash
szejo --help
szejo --version
szejo secrets check
szejo up
```

## Layout

- `src/szejo/` — package and CLI
- `.szejo/` — config examples, secrets example, shared cloud-agent `environment.json` (see `.szejo/README.md`)
- `.sops.yaml` — creation rules for `.szejo/*.sops.*`
- `szejo-build.docker-compose.yaml` — compose file later PRs extend
- `AGENTS.md` — rules for agents working in this repo
