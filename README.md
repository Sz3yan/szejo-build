# szejo-build

Infra and guardrails for any coding agent, on hardware you own, where only a human can push to production.

## Status

Python CLI skeleton. Later PRs add sops+age secrets, `szejo up`, hardened sandboxes, and network commands. Out-of-scope deploy/OIDC/Vault surfaces stay stubbed.

## Setup

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
```

## Verify

```bash
make check
```

Also exercise the CLI:

```bash
szejo --help
szejo --version
szejo up
```

## Layout

- `src/szejo/` — package and CLI
- `.szejo/` — config examples and shared cloud-agent `environment.json` (see `.szejo/README.md`)
- `szejo-build.docker-compose.yaml` — compose file later PRs extend
- `AGENTS.md` — rules for agents working in this repo
