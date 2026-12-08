# `.szejo/` layout

The CLI finds this directory by walking parents of the current working directory
until it sees a folder named `.szejo`. That folder's parent is the repo root.

## Committed vs local

| Path | Role |
| --- | --- |
| `*.example.json` | Committed plaintext templates. Safe for a public repo. |
| `*.example.sops.json` / `*.example.sops.yaml` | Committed sops-encrypted examples. |
| `*.json` (no `.example`) | Local/runtime configs and plaintext secrets. Gitignored. |
| `secrets.sops.json` | Local encrypted secrets file. Gitignored. |
| `environment.json` | Shared Cursor cloud-agent environment. Committed on purpose; source for `make environment`. |

Commands that write under `.szejo/` must be idempotent: re-running them with the
same inputs leaves the same files.

## Secrets contract

Plaintext shape (`secrets.json` / `secrets.example.json`): a JSON object of string
keys to string values (dummy example: `{"example_token": "not-a-real-secret"}`).

| File | Role |
| --- | --- |
| `secrets.example.json` | Committed dummy plaintext template. |
| `secrets.json` | Local plaintext secrets. Gitignored. Never commit. |
| `secrets.example.sops.json` | Committed encrypted example (test age key only). |
| `secrets.sops.json` | Local encrypted secrets. Gitignored. |

Encrypted files match `.szejo/*.sops.*`. Repo-root `.sops.yaml` only covers
`.szejo/*.example.sops.*` (test fixture recipient). Real files never use that rule:
`szejo secrets edit` derives the recipient from the local age key and passes
`--age` explicitly. `check` / `edit` fail closed if a non-example sops file is
encrypted to the public test fixture recipient.

Age private key resolution:

1. `$SZEJO_AGE_KEY_FILE` when set
2. else sops default `~/.config/sops/age/keys.txt`

`szejo secrets init` creates that key file if missing (never overwrites, never prints
the private key). The private key under `tests/fixtures/age-test-key.txt` is a
labelled throwaway test fixture for decrypting the committed example only.

## Compose / `szejo up` contract

| Name | Role |
| --- | --- |
| `ComposePaths` | Repo root + `szejo-build.docker-compose.yaml` + `.szejo` paths |
| Sops input | Same resolution as secrets: `.szejo/secrets.sops.json` if present, else `.szejo/secrets.example.sops.json` |
| Injected env | Decrypted string map with keys uppercased (`example_token` → `EXAMPLE_TOKEN`) |

`szejo up` fails closed on `secrets check`, decrypts in memory only, and passes the
uppercase map as the environment of the `docker compose` process. Services opt in
by name (`environment: [EXAMPLE_TOKEN]`). Plaintext never lands on disk during `up`.
One sops file feeds the whole stack. `szejo down` and `szejo status` are idempotent
compose wrappers (`down --remove-orphans`, `ps`).

## Sandbox contract

| Name | Role |
| --- | --- |
| `SandboxSpec` | Parsed from `.szejo/sandbox.json`, else `.szejo/sandbox.example.json` |
| `SandboxId` | Opaque id (`sb-` + hex). Docker label `szejo.sandbox.id` |
| `SandboxState` | Derived only: `creating` \| `running` \| `idle` \| `stopped` \| `removed` |
| `EgressRule` | `domain` (exact or `*.` suffix), `methods`, `paths`, `https_connect` |
| `AuditEvent` | One hash-chained `build.sandbox.*` event per command and per egress allow/deny (`api/README.md`, Audit chain) |

Identity comes from Docker labels (`szejo.sandbox`, `szejo.sandbox.id`,
`szejo.sandbox.role`, `szejo.sandbox.repo`). There is no parallel szejo state
file. Idle freshness uses a stamp on the sandbox workspace volume. Hardening is
always enforced: non-root, read-only root, tmpfs scratch, workspace volume only,
`--cap-drop ALL`, `no-new-privileges`, default seccomp, pids/memory/CPU limits.
`network` is `none` (strictest) or `egress-proxy` (internal Docker network plus
pinned Envoy forward proxy). Weaker specs are refused at parse time.

`egress_allowlist` is a list of `EgressRule` objects. String entries are
rejected. Method and path filters apply to plain HTTP. `https_connect: true`
allows `CONNECT` to `domain:443` only; szejo never MITMs TLS, so method/path
inside HTTPS are not visible and are not enforced. Bare domain `*` is refused.

In `egress-proxy` mode each sandbox gets an `--internal` network and an Envoy
container that also joins the shared `szejo-egress` network. The sandbox receives
`HTTP_PROXY`/`HTTPS_PROXY` pointing at Envoy. Everything not matched returns 403
and an audit deny event. `down` removes the proxy and internal network once no
sandbox uses them.

Commands: `szejo sandbox create|exec|attach|interrupt|reap|down|ls` and
`szejo sandbox pool fill`. All are idempotent. `reap` is safe to cron.

## Network contract

| Name | Role |
| --- | --- |
| `ServiceDocument` | `.szejo/service.json` (`version`, `services[]`) |
| `ServiceEntry` | `id`, `address`, `port`, `exposure` (`tailnet`\|`public`), `routes`, `egress_allowlist`; optional `secrets` (vault refs) and `compose_service` (what `szejo deploy` builds, default `id`) |
| `NetworkClient` | `network/clients/<id>.json`; `status` is `present` or `missing` |
| `PublicApproval` | For `exposure=public` only: `pending` or `approved` (human-only) |
| Schemas | `.szejo/schemas/*.schema.json` (draft 2020-12) |

| Path | Role |
| --- | --- |
| `service.example.json` | Committed service fixture |
| `env.example.json` | Committed non-secret compose env map |
| `schemas/` | Committed JSON Schemas for service, client, sandbox, environment, env |
| `../network/clients/*.example.json` | Committed client fixtures |
| `deploys/` | Deploy plans from `szejo deploy <id> --plan`, one `dp-*.json` each (gitignored) |

`szejo doctor` validates every present schema-mapped `.szejo/` file and names
the file, JSON path, and reason on failure. `szejo discover` upserts all
services into `network/clients/` and marks disappeared services `missing`
(never deletes). `szejo register <id>` upserts one. Both are idempotent
(atomic temp + rename). Public clients are written `pending`; only a human edit
sets `approved`, which discover/register preserve. `szejo network render` turns
client files into `network/render/ingress-envoy.json` and
`network/render/egress-envoy.json` (reuses `egress.render_envoy_config`; render
only). Ingress binds `127.0.0.1` and skips public clients until
`public_approval` is `approved` (prints each skip). Discover/register keep
`approved` only when address, port, and routes are unchanged; otherwise reset
to `pending`. `szejo env sync` writes `.szejo/env.json` (else the example) into
`szejo-build.env` without touching secrets.

## Other examples

- `sandbox.example.json` — sandbox defaults for `szejo sandbox`
- `service.example.json` — services for `discover` / `register`
- `env.example.json` — non-secret compose env for `env sync`

Copy an example to the non-example name only on a machine you control. Never
commit real hostnames, IPs, keys, or tokens.

## Bot and secret references

| File | Schema | What |
| --- | --- | --- |
| `bot.json` / `bot.example.json` | `bot.schema.json` | szejo-bot URL, expected issuer, audience `build`, cache and timeout. No tokens |
| `daemon.json` / `daemon.example.json` | `daemon.schema.json` | Where szejod listens (`127.0.0.1:8470` by default) and the exec timeout |
| any `secrets` field | `secret-refs.schema.json` | `UPPER_SNAKE` name to `vault://service/name#vN`. Never a value |

