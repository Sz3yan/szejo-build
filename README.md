# szejo-build

Infra and guardrails for any coding agent, on hardware you own, where only a human can push to production.

## Status

Python CLI with sops+age secrets, `szejo up` / `down` / `status` for a local
compose stack, and hardened `szejo sandbox` containers (`network: none` or
`network: egress-proxy` with an Envoy allowlist). Later PRs add network
commands. Out-of-scope deploy/OIDC/Vault surfaces stay stubbed.

## Setup

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
```

Requires `sops` 3.13.3, `age` 1.2.1, and Docker Compose on `PATH` (pinned in `.cursor/Dockerfile`).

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

## Local stack

```bash
export SZEJO_AGE_KEY_FILE="$PWD/tests/fixtures/age-test-key.txt"
szejo up
szejo status
szejo down
```

`up` runs secrets check, decrypts the sops file in memory, injects values as
uppercase environment variables into the `docker compose` process only (no
plaintext on disk), then `docker compose up -d --wait`. Compose file:
`szejo-build.docker-compose.yaml` at the repo root.

## Sandbox

```bash
szejo sandbox create
szejo sandbox exec <id> -- id
szejo sandbox ls
szejo sandbox reap
szejo sandbox down <id>
szejo sandbox pool fill
```

Defaults: `.szejo/sandbox.json` or `.szejo/sandbox.example.json`. Audit JSONL:
`.szejo/audit.json` (gitignored). `network: none` is fully offline.
`network: egress-proxy` uses a per-sandbox internal network and Envoy forward
proxy; `egress_allowlist` is a list of rule objects (domain / methods / paths /
`https_connect`). Method and path apply to HTTP; HTTPS is CONNECT to host:443
only (no MITM).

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
szejo status
szejo down
szejo sandbox create
szejo sandbox ls
szejo sandbox down
```

## Layout

- `src/szejo/` — package and CLI
- `.szejo/` — config examples, secrets example, shared cloud-agent `environment.json` (see `.szejo/README.md`)
- `.sops.yaml` — creation rules for `.szejo/*.sops.*`
- `szejo-build.docker-compose.yaml` — local stack brought up by `szejo up`
- `AGENTS.md` — rules for agents working in this repo
