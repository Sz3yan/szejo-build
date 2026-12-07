# szejo.api/v1

One contract. bot, build and atlas all speak it. No separate api repo.

```mermaid
flowchart LR
  C[caller] -->|Mainframe token or scoped key| R{route}
  R --> B["/v1/bot"]
  R --> D["/v1/build"]
  R --> A["/v1/atlas (later)"]
  B & D & A --> E[(one audit event)]
  D -.->|vault:// refs only| V[Vault]
```

## Rules

| Rule | Meaning |
|---|---|
| Sign-in | Mainframe (OIDC). Machines use scoped keys made in Mainframe |
| Identity | Server-side only. No header or field is identity |
| Scopes | `group:action`, e.g. `build:sandbox`. Missing scope: 403 |
| Audit | Every route names one event in `x-audit-event`, same name in all repos |
| Secrets | Only `vault://service/name#vN`. Never a value, in a body, log or event |

## One call

```mermaid
sequenceDiagram
  participant C as caller
  participant S as service
  participant M as Mainframe
  participant A as audit.json
  C->>S: request + token
  S->>M: verify, resolve identity + scopes
  S->>S: scope check (401 / 403)
  S->>A: append x-audit-event
  S-->>C: response + X-Szejo-Audit-Event
```

`x-audit-sink`: `chain` writes to the hash-chained `audit.json`. `log` is a structured log line only, for high-frequency routes such as health.

## Routes

`x-status`: **implemented** exists today, **cli-only** exists as a command, **planned** not built, **later** not before atlas ships.

| Route | Audit event | Status |
|---|---|---|
| `GET /v1/bot/health` | `bot.health.checked` | implemented (as `/health`) |
| `POST /v1/bot/audit/events` | `bot.audit.appended` | cli-only |
| `GET /v1/bot/audit/verify` | `bot.audit.verified` | cli-only |
| `GET /v1/build/doctor` | `build.doctor.ran` | cli-only |
| `GET /v1/build/services` | `build.services.discovered` | cli-only |
| `POST /v1/build/services/{id}/register` | `build.service.registered` | cli-only |
| `POST /v1/build/sandboxes` | `build.sandbox.created` | cli-only |
| `GET /v1/build/sandboxes` | `build.sandbox.listed` | cli-only |
| `POST /v1/build/sandboxes/{id}/exec` | `build.sandbox.executed` | cli-only |
| `DELETE /v1/build/sandboxes/{id}` | `build.sandbox.removed` | cli-only |
| `POST /v1/build/secrets/check` | `build.secrets.checked` | planned |
| `POST /v1/atlas/analyses` | `atlas.analysis.submitted` | later |
| `GET /v1/atlas/analyses/{id}` | `atlas.analysis.read` | later |
| `POST /v1/atlas/verify` | `atlas.claims.verified` | later |
| `GET /v1/atlas/files/{sha256}/triage` | `atlas.triage.exported` | later |
| `GET /v1/atlas/usage` | `atlas.usage.read` | later |

Lifted from szejo-bot: `/health`, `audit append`, `audit verify`, the event shape and the hash rule. Lifted from szejo-atlas: its `/v1/*` routes, regrouped under `/v1/atlas`. Atlas verdict words stay `proven-malicious` and `not-proven`.

## Files

| File | What |
|---|---|
| `openapi.json` | The routes. OpenAPI 3.1 |
| `schemas/audit-event.v1.schema.json` | The audit event, same as `audit.json` entries |
| `../tests/test_api_contract.py` | Fails if a route lacks an event, auth or scope, or a secret-looking field appears |

## Open points for sy

- `vault://` grammar is a guess (`vault://service/name#vN`). Confirm.
- szejo-bot accepts audit sources `mainframe`, `vault`, `mcp`, `bot`. `build` and `atlas` are in the contract and need a bot PR.
- Atlas today uses tenant bearer tokens and unprefixed `/v1/*`. Moving to scoped keys and `/v1/atlas/*` is a follow-up in szejo-atlas.
- Only `/health` is a real HTTP route today. Everything marked cli-only has no server yet.

## Changing it

Contract first, in this repo, in its own PR. Then bot and atlas follow.
