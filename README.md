# szejo-build

Infra and guardrails for any coding agent, on hardware you own, where only a human can push to production.

## Status

Python CLI with sops+age secrets, `szejo up` / `down` / `status` for a local
compose stack, hardened `szejo sandbox` containers (`network: none` or
`network: egress-proxy` with an Envoy allowlist), and a network contract
(`doctor`, `discover` / `register`, `network render`, `env sync`). Out-of-scope
deploy stays stubbed. Build verifies Mainframe access tokens and resolves
`vault://` references through szejo-bot (`src/szejo/auth.py`,
`src/szejo/vault_ref.py`); until szejo-bot serves those routes, only the test
doubles are exercised. `szejo daemon` (szejod) serves the build routes of
`api/` over HTTP on loopback.

## API contract

`api/` holds `szejo.api/v1`, the one contract bot, build and atlas share. See `api/README.md`.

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

Defaults: `.szejo/sandbox.json` or `.szejo/sandbox.example.json`. `network: none` is fully offline.

## Mainframe and Vault

Build never issues tokens or stores secrets. It verifies the caller's Mainframe
access token (Ed25519 `at+jwt`, checked against the JWKS and revocation list)
and resolves `vault://service/name#vN` references with the caller's token, in
memory only. Configure where szejo-bot lives in `.szejo/bot.json` (copy
`.szejo/bot.example.json`; `https`, or `http` on loopback only).

Services and sandbox specs may list secrets by reference only:

```json
"secrets": { "API_KEY": "vault://example/name#v1" }
```

A plain value is refused. Sandboxes get the names (`SZEJO_SECRET_NAMES`), never
the values.

## Deploy plan

```bash
szejo deploy example-api --plan          # human summary
szejo deploy example-api --plan --json   # the DeployPlan document
```

Reads the service from `.szejo/service.json` (desired) and its client file in
`network/clients/` (current), then:

1. scans what would go into the image (the compose service's build context) and
   every `.env*` with gitleaks, using the gate's rules and no ignore file. A hit
   refuses the plan, names the file, line and rule (never the value) and appends
   `build.deploy.blocked`;
2. builds the image locally with `docker compose build` (service
   `compose_service`, default the id) and records its local image id as the
   digest. No registry;
3. writes the plan to `.szejo/deploys/<dp-id>.json` (gitignored) and appends
   `build.deploy.proposed` with its `plan_hash`.

A delete, a removed volume or any change to or from `public` exposure marks the
plan destructive. Egress rules added and removed, secrets as `vault://`
references and the services touched are listed. Nothing changes in production:
without `--plan`, `szejo deploy` refuses (approval comes in prompt 6).

## Daemon

```bash
szejo daemon                 # or szejod; needs .szejo/bot.json
curl -s http://127.0.0.1:8470/v1/build/health
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8470/v1/build/sandboxes
```

szejod serves `GET /v1/build/health` (public) and the `/v1/build` doctor,
services and sandbox routes listed as implemented in `api/README.md`. Every call
is checked against a Mainframe access token and the route's scope, and appends
exactly one audit event, whose `event_id` comes back as `X-Szejo-Audit-Event`.
401 and 403 append `build.auth.denied`; a request refused before anything ran
appends `build.request.rejected`. Identity comes from the token only, never a
header. No CORS.

It binds to `127.0.0.1:8470` (`.szejo/daemon.json`, see
`.szejo/daemon.example.json`); a non-loopback address needs
`--allow-non-loopback`. Bodies are validated against the OpenAPI schema and
unknown fields are refused. Sandboxes created over HTTP use one fixed profile:
`network: none`, read-only root, no secrets, resource limits from the sandbox
spec; the caller cannot change them. SIGTERM stops accepting calls and drains
the ones in flight. The contract is read from `api/` in the checkout
(`SZEJO_API_DIR` overrides).

For tests, `szejo scopes mint-test --key tests/fixtures/mainframe-test-key.json
--scope build:sandbox` signs a machine token with the published test key
(`--print-jwks` prints its public key for a fake Mainframe). It refuses any key
not marked `test_only`. Real tokens come from Mainframe only. Atlas's call
sequence: `api/README.md`, Atlas handshake.

## Audit

```bash
szejo audit verify
szejo audit tail -n 20
```

`.szejo/audit.json` (gitignored; path from `audit_log` in the sandbox spec) is
the same hash-chained file szejo-bot writes: one JSON document, one event per
sandbox, doctor, discover and register command, named as in `api/`. Rule:
`api/README.md`, Audit chain. A plain JSON-lines file from before the chain is
reported as unchained and left untouched; move it aside to start a chain.
`network: egress-proxy` uses a per-sandbox internal network and Envoy forward
proxy; `egress_allowlist` is a list of rule objects (domain / methods / paths /
`https_connect`). Method and path apply to HTTP; HTTPS is CONNECT to host:443
only (no MITM).

## Network contract

```bash
szejo doctor
cp .szejo/service.example.json .szejo/service.json
szejo discover
szejo register example-api
szejo network render
szejo env sync
```

Schemas live under `.szejo/schemas/`. `discover` / `register` write
`network/clients/<id>.json` (idempotent, atomic). Public exposure stays
`pending` until a human sets `approved` (reset if address/port/routes change).
`network render` writes Envoy ingress and egress JSON under `network/render/`
(ingress on `127.0.0.1`; public clients skipped until approved; no live reload).
`env sync` writes non-secret keys from `.szejo/env.json` into `szejo-build.env`.

## Verify

```bash
make check
```

Also exercise the CLI:

```bash
bin/szejo --help
bin/szejo --version
bin/szejo doctor
bin/szejo secrets check
szejo up
szejo status
szejo down
szejo sandbox create
szejo sandbox ls
szejo sandbox down
```

## Layout

- `src/szejo/` — package and CLI
- `bin/szejo` — repo-local CLI entry
- `.szejo/` — config examples, schemas, secrets example, shared cloud-agent `environment.json` (see `.szejo/README.md`)
- `network/clients/` — discovered client fixtures (`*.example.json` committed)
- `.sops.yaml` — creation rules for `.szejo/*.sops.*`
- `szejo-build.docker-compose.yaml` — local stack brought up by `szejo up`
- `AGENTS.md` — rules for agents working in this repo
