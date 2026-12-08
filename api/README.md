# szejo.api/v1

One contract. bot, build and atlas all speak it. No separate api repo.

```mermaid
flowchart LR
  K[machine] -->|scoped key| T[Mainframe token endpoint]
  T -->|access token| C[caller]
  C -->|access token| R{route}
  R --> B["/v1/bot"]
  R --> D["/v1/build"]
  R --> A["/v1/atlas (later)"]
  B & D & A --> E[(one audit event)]
  D -.->|vault:// refs only| V[Vault]
```

## Rules

| Rule | Meaning |
|---|---|
| Sign-in | Mainframe. People: passkey sign-in, then step-up. Machines: a scoped key, exchanged for an access token |
| Identity | Server-side only. No header or field is identity |
| Scopes | `group:action`, e.g. `build:sandbox`, listed in `x-scopes`. No token, or a malformed, forged, expired, not-yet-valid or revoked one: 401. A valid token without the route's scope or `x-token-use`: 403 |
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
  S->>M: JWKS + revocations (cached)
  S->>S: verify token, identity + scopes from claims
  S->>S: scope check (401 / 403)
  S->>A: append x-audit-event
  S-->>C: response + X-Szejo-Audit-Event
```

Every non-public route also names `x-denial-event`: the event a 401, 403 or 429 appends, and on build a 503 when Mainframe's keys or revocations could not be fetched (fail closed). It is `<group>.auth.denied`, or a specific name on the credential routes (`bot.mainframe.token.denied`, `bot.mainframe.enrolment.denied`, `bot.mainframe.signin.denied`, `bot.mainframe.stepup.denied`). `schemas/audit-event.v1.schema.json` allows exactly the route and denial events listed in `openapi.json`, nothing else. Names have three or four dot-separated parts.

`x-audit-sink`: `chain` writes to the hash-chained `audit.json`. `log` is a structured log line only, for high-frequency routes such as health.

## Routes

`x-status`: **implemented** is served over HTTP today (build: by szejod, `szejo daemon`), **cli-only** exists as a command, **planned** not built, **later** not before atlas ships.

| Route | Audit event | Status |
|---|---|---|
| `GET /v1/bot/health` | `bot.health.checked` | implemented (as `/health`) |
| `POST /v1/bot/audit/events` | `bot.audit.appended` | cli-only |
| `GET /v1/bot/audit/verify` | `bot.audit.verified` | cli-only |
| `POST /v1/bot/mainframe/token` | `bot.mainframe.token.issued` | planned |
| `GET /v1/bot/mainframe/jwks` | `bot.mainframe.jwks.read` | planned |
| `GET /v1/bot/mainframe/revocations` | `bot.mainframe.revocations.read` | planned |
| `POST /v1/bot/mainframe/tokens/{jti}/revoke` | `bot.mainframe.token.revoked` | planned |
| `POST /v1/bot/mainframe/machines` | `bot.mainframe.machine.created` | planned |
| `GET /v1/bot/mainframe/machines` | `bot.mainframe.machine.listed` | planned |
| `DELETE /v1/bot/mainframe/machines/{id}` | `bot.mainframe.machine.revoked` | planned |
| `POST /v1/bot/mainframe/machines/{id}/keys` | `bot.mainframe.key.created` | planned |
| `GET /v1/bot/mainframe/machines/{id}/keys` | `bot.mainframe.key.listed` | planned |
| `DELETE /v1/bot/mainframe/machines/{id}/keys/{key_id}` | `bot.mainframe.key.revoked` | planned |
| `POST /v1/bot/mainframe/people` | `bot.mainframe.person.created` | planned |
| `GET /v1/bot/mainframe/people` | `bot.mainframe.person.listed` | planned |
| `DELETE /v1/bot/mainframe/people/{id}` | `bot.mainframe.person.disabled` | planned |
| `POST /v1/bot/mainframe/orgs` | `bot.mainframe.org.created` | planned |
| `GET /v1/bot/mainframe/orgs` | `bot.mainframe.org.listed` | planned |
| `POST /v1/bot/mainframe/enrolments` | `bot.mainframe.enrolment.created` | planned |
| `POST /v1/bot/mainframe/enrolments/redeem` | `bot.mainframe.enrolment.redeemed` | planned |
| `POST /v1/bot/mainframe/passkeys` | `bot.mainframe.passkey.registered` | planned |
| `POST /v1/bot/mainframe/signin/options` | `bot.mainframe.signin.started` | planned |
| `POST /v1/bot/mainframe/signin` | `bot.mainframe.signin.completed` | planned |
| `POST /v1/bot/mainframe/stepup/options` | `bot.mainframe.stepup.started` | planned |
| `POST /v1/bot/mainframe/stepup` | `bot.mainframe.stepup.completed` | planned |
| `GET /v1/bot/mainframe/sessions` | `bot.mainframe.session.listed` | planned |
| `DELETE /v1/bot/mainframe/sessions/{id}` | `bot.mainframe.session.revoked` | planned |
| `GET /v1/bot/vault/secrets/{service}` | `bot.vault.secret.listed` | planned |
| `PUT /v1/bot/vault/secrets/{service}/{name}` | `bot.vault.secret.written` | planned |
| `POST /v1/bot/vault/read` | `bot.vault.secret.read` | planned |
| `POST /v1/bot/jobs` | `bot.job.created` | planned |
| `GET /v1/bot/jobs/{id}` | `bot.job.read` | planned |
| `POST /v1/bot/jobs/{id}/cancel` | `bot.job.cancelled` | planned |
| `GET /v1/bot/findings` | `bot.finding.listed` | planned |
| `GET /v1/bot/findings/{id}` | `bot.finding.read` | planned |
| `GET /v1/bot/approvals` | `bot.approval.listed` | planned |
| `GET /v1/bot/approvals/{id}` | `bot.approval.read` | planned |
| `POST /v1/bot/approvals/{id}/grant` | `bot.approval.granted` | planned |
| `POST /v1/bot/approvals/{id}/deny` | `bot.approval.rejected` | planned |
| `POST /v1/bot/agents` | `bot.agent.registered` | planned |
| `GET /v1/bot/agents/{id}` | `bot.agent.read` | planned |
| `POST /v1/bot/agents/{id}/revoke` | `bot.agent.revoked` | planned |
| `POST /v1/bot/agents/{id}/restore` | `bot.agent.restored` | planned |
| `POST /v1/bot/quarantine` | `bot.session.quarantined` | planned |
| `POST /v1/bot/mainframe/exchange` | `bot.mainframe.token.exchanged` | planned |
| `POST /v1/bot/gate/check` | `bot.gate.decision` | planned |
| `GET /v1/bot/gate/decisions/{id}` | `bot.gate.decision.read` | planned |
| `POST /v1/bot/webhooks/github` | `bot.webhook.received` | planned |
| `POST /v1/bot/triage/notify` | `bot.triage.notified` | planned |
| `POST /v1/bot/vault/secrets/{service}/{name}/versions/{version}/revoke` | `bot.vault.secret.revoked` | planned |
| `POST /v1/bot/vault/secrets/{service}/{name}/versions/{version}/restore` | `bot.vault.secret.restored` | planned |
| `GET /v1/build/health` | `build.health.checked` | implemented (szejod) |
| `GET /v1/build/doctor` | `build.doctor.ran` | implemented (szejod) |
| `GET /v1/build/services` | `build.services.discovered` | implemented (szejod) |
| `POST /v1/build/services/{id}/register` | `build.service.registered` | implemented (szejod) |
| `POST /v1/build/sandboxes` | `build.sandbox.created` | implemented (szejod) |
| `GET /v1/build/sandboxes` | `build.sandbox.listed` | implemented (szejod) |
| `POST /v1/build/sandboxes/{id}/exec` | `build.sandbox.executed` | implemented (szejod) |
| `DELETE /v1/build/sandboxes/{id}` | `build.sandbox.removed` | implemented (szejod) |
| `POST /v1/build/secrets/check` | `build.secrets.checked` | planned |
| `POST /v1/build/deploys` | `build.deploy.proposed` | cli-only |
| `GET /v1/build/deploys/{id}` | `build.deploy.read` | planned |
| `POST /v1/build/deploys/{id}/approve` | `build.deploy.approved` | implemented |
| `POST /v1/build/deploys/{id}/reject` | `build.deploy.rejected` | implemented |
| `POST /v1/build/deploys/{id}/apply` | `build.deploy.applied` | implemented |
| `POST /v1/build/deploys/{id}/rollback` | `build.release.rolled_back` | implemented |
| `POST /v1/atlas/analyses` | `atlas.analysis.submitted` | later |
| `GET /v1/atlas/analyses/{id}` | `atlas.analysis.read` | later |
| `POST /v1/atlas/verify` | `atlas.claims.verified` | later |
| `GET /v1/atlas/files/{sha256}/triage` | `atlas.triage.exported` | later |
| `GET /v1/atlas/usage` | `atlas.usage.read` | later |

Lifted from szejo-bot: `/health`, `audit append`, `audit verify`, the event shape and the hash rule. Lifted from szejo-atlas: its `/v1/*` routes, regrouped under `/v1/atlas`. Atlas verdict words stay `proven-malicious` and `not-proven`.

## Audit chain

One file format and one hash rule in every repo. szejo-bot's `src/szejo_bot/audit.py` is the reference implementation; build's `src/szejo/audit.py` follows it.

| Part | Rule |
|---|---|
| File | `audit.json` is one JSON document, `{"version": 1, "events": [...]}` (`schemas/audit-log.v1.schema.json`). Not JSON lines |
| Event | Exactly the fields of `schemas/audit-event.v1.schema.json`, no others |
| `sequence` | Starts at 1, contiguous, equals the event's position |
| Genesis | The first event has `previous_hash: null`. Every later event's `previous_hash` is the `hash` of the one before |
| Hash | `sha256` of `json.dumps(event_without_hash, sort_keys=True, separators=(",", ":"), ensure_ascii=True)` encoded as UTF-8, as lowercase hex. Every field except `hash` is hashed, including `data` |
| `recorded_at` | UTC ISO 8601 with offset, e.g. `2026-12-08T03:00:00.123456+00:00` |
| `data` | JSON only. No key, at any depth, named `password`, `secret`, `token`, `credential` or `private_key` (case-insensitive): append refuses it. build also redacts secret-looking values before hashing |
| Append | Take an exclusive `flock` on `<file>.lock`, read and verify the whole chain, refuse if it is broken, write the new document to a temp file in the same directory, `fsync`, `rename` over the file, `fsync` the directory |
| Verify | Shared `flock` on `<file>.lock`. Walk from sequence 1; the first event whose fields, sequence, `previous_hash` or hash do not match is the break |
| Old files | A file of plain JSON lines (build before this rule) is reported as unchained. It is never rewritten; append refuses until it is moved aside |

Events with no route are listed in `openapi.json` under `x-events` (today: build's sandbox attach, interrupt, reap, pool fill, egress allow/deny, `build.request.rejected` for a request szejod refused before anything ran, and `build.deploy.blocked` for a deploy plan the secrets scan refused or an apply the gate refused, `build.release.signed` and `build.release.healthy`). `schemas/audit-event.v1.schema.json` allows exactly the route events, the denial events and `x-events`.

Mainframe's and Vault's own records (sessions, keys, secret versions) live in their own store in szejo-bot. They are not part of this chain and are not hash-linked to it; what crosses into `audit.json` is the contract event each route names.

## Mainframe tokens

Planned in szejo-bot (prompts 2A, 2C). Build and atlas only verify; they never issue.

| Step | What |
|---|---|
| Machine | Holds a scoped key `szk_<key_id>_<secret>`, made by a person in Mainframe, shown once, stored as a hash. Accepted only by `POST /v1/bot/mainframe/token` |
| Token | `POST /v1/bot/mainframe/token` with `Authorization: Bearer <scoped key>` returns `AccessToken` (`token_use: machine`, at most 900 s) |
| Person | Enrolment code, then passkey registration, then sign-in: a session and an `AccessToken` (`token_use: person`) without `build:approve` |
| Step-up | A fresh passkey assertion inside the session returns a token that may carry `build:approve`: at most 300 s, `step_up_at` set, used once by build |
| Verify | Signature by `kid` against `GET /v1/bot/mainframe/jwks`, `typ`, `iss`, `aud`, `nbf`/`exp`, `jti` not in `GET /v1/bot/mainframe/revocations`, the route's `x-token-use`, then scopes |

Access token: compact JWS, Ed25519.

```json
{"alg": "EdDSA", "typ": "at+jwt", "kid": "2026-12-a"}
```

```json
{
  "iss": "https://mainframe.example.com",
  "sub": "machine:<uuid>",
  "aud": ["build"],
  "org": "<uuid>",
  "scopes": ["build:sandbox"],
  "jti": "<uuid>",
  "iat": 1700000000,
  "nbf": 1700000000,
  "exp": 1700000900,
  "token_use": "machine",
  "key_id": "<8 chars>"
}
```

Person tokens carry `sub: person:<uuid>` and `sid` instead of `key_id`; step-up tokens add `step_up_at`. The schemas are `AccessTokenHeader` and `AccessTokenClaims`; `additionalProperties` is false, so no email or name rides in a token.

JWKS: public Ed25519 keys only, current plus still-valid previous after rotation.

```json
{"keys": [{"kty": "OKP", "crv": "Ed25519", "x": "<43 chars base64url>", "kid": "2026-12-a", "alg": "EdDSA", "use": "sig"}]}
```

### Scopes

`group:action`, optionally narrowed: `bot:audit:write`, `bot:vault:read:atlas`. Pattern in `Scope`; every scope a route names is in `x-scopes`.

| Scope | Who | For |
|---|---|---|
| `bot:mainframe:admin` | person (key and identity routes), any (token revoke) | machines, keys, people, orgs, enrolments, revocation |
| `bot:mainframe:read` | any | list machines, keys, people, orgs |
| `bot:mainframe:session` | person | own sessions, step-up |
| `bot:vault:read:{service}` | any | read one service's secrets |
| `bot:vault:write:{service}` | any | write one service's secrets |
| `bot:vault:list:{service}` | any | list one service's names |
| `bot:job` | any | create, read and cancel jobs |
| `bot:finding` | any | list and read findings, record triage deliveries |
| `bot:approval` | any (deny: person) | list, read and deny approvals |
| `bot:approve` | person, after step-up only | grant an approval, restore an agent or a Vault version. Never delegable |
| `bot:admin` | any | register, read and revoke agents, quarantine a session or token. Never delegable |
| `bot:gate` | any | `POST /v1/bot/gate/check` and its poll. A service identity for MCP |
| `bot:agent` | any | `POST /v1/bot/mainframe/exchange` |
| `build:doctor` | any | `GET /v1/build/doctor` |
| `build:discover` | any | `GET /v1/build/services`, `POST /v1/build/services/{id}/register` |
| `build:sandbox` | any | every `/v1/build/sandboxes` route |
| `build:secrets` | any | `POST /v1/build/secrets/check` (planned) |
| `build:deploy` | any | `POST /v1/build/deploys`, `GET /v1/build/deploys/{id}` (plans only, no production change); `apply` of an approved and signed plan; manual `rollback` |
| `build:approve` | person, after step-up only | `approve` and `reject` a deploy. Never on a scoped key: `ScopedKeyCreate` refuses it, `AccessTokenClaims` rejects it without `token_use: person` and `step_up_at` |
| `build:llm` | any | LLM gateway (prompt 8). No route yet |

### Identity in build

Build verifies, never issues (`src/szejo/auth.py`). It takes the bearer token from `Authorization` only and derives subject, org and scopes from the verified claims; `X-User`-style headers are never read. Mainframe's URL and issuer come from `.szejo/bot.json` (`bot.example.json` uses example.com).

### Fields that may hold a secret value

Listed in `tests/test_api_contract.py` and marked `x-secret-value`. Every one travels with `Cache-Control: no-store` and never reaches a log or an audit line.

| Schema | Field | Why |
|---|---|---|
| `ScopedKeyCreated` | `key` | One-time key creation response |
| `VaultSecretWrite` | `value` | Secret write request body |
| `VaultSecretValue` | `value` | Vault read response: the one place a value is handed to a caller |
| `AccessToken` | `access_token` | The bearer token itself. Audit lines carry `jti` only |
| `EnrolmentCreated` | `enrolment_code` | One-time enrolment code, shown once |
| `EnrolmentRedeem` | `enrolment_code` | The person handing it back |

## Vault

Planned in szejo-bot (prompt 2B). `PUT /v1/bot/vault/secrets/{service}/{name}` appends a version and returns its `vault://service/name#vN`. `POST /v1/bot/vault/read` with `{"ref": "vault://service/name#vN"}` returns `{ref, version, value}`; no `#vN` means latest and the returned `ref` is always pinned. `GET /v1/bot/vault/secrets/{service}` lists names and versions, never values. A reference that does not match `VaultRef` is 422.

## Bot routes

Planned in szejo-bot (prompts B4 to B10). One diagram, then the rules.

```mermaid
flowchart LR
  W[GitHub webhook] -->|HMAC| T[triage]
  A[(audit.json)] --> T
  T --> F[finding]
  F -->|notify| S((sy))
  G[agent tool call] -->|bot:gate| K{gate}
  K -->|allow / block| G
  K -->|ask| P[approval]
  P -->|passkey tap, bot:approve| X[action]
  X --> A
```

| Rule | Meaning |
|---|---|
| Never delegable | `bot:approve`, `build:approve` and `bot:admin` (`NonDelegableScope`). An agent mandate and an exchanged credential carry `DelegableScope` only |
| Exchange | `POST /v1/bot/mainframe/exchange`: the agent's own access token is the Bearer; the result lives at most 300 s, scopes a subset of that token and the mandate, claim `agent` set |
| Approval | One object per action: `action_hash` binds it. `grant` needs a person token from a step-up, is single use, and is refused for a changed hash or after `expires_at`. The signed assertion rides in the grant event |
| Findings | Each cites `cited_event_ids`; the server checks they exist and the chain verifies before storing |
| Gate | The agent is the verified token's subject or `agent` claim. The body holds the tool, a redacted summary and the argument hash, never identity |
| Webhook | `x-pre-auth`: HMAC signature, replay window, 429 on abuse. No token |

Names from the szejo bot doc, mapped to the contract: `bot.job.start` is `bot.job.created`, `bot.job.read`, `bot.job.cancel` is `bot.job.cancelled`, `bot.finding.read`, `bot.approval.list` is `bot.approval.listed`, `bot.approval.grant` is `bot.approval.granted`, `bot.approval.deny` is `bot.approval.rejected`, `agent.revoke` is `bot.agent.revoked`, `session.quarantine` is `bot.session.quarantined`, `bot.gate.decision`, `bot.webhook.receive` is `bot.webhook.received`, `bot.triage.notify` is `bot.triage.notified`.

Added beyond the list, because later prompts need them: Vault version revoke and restore (B2, B8), the gate poll route (B9), the token exchange route (B4), and route-less lifecycle events (`bot.job.*`, `bot.finding.raised`, `bot.approval.requested`, `bot.action.*`, `bot.gate.policy_changed`).

## Atlas handshake

How atlas runs code in a build sandbox. Atlas never holds a build credential of its own: a person creates a scoped key for atlas's machine in Mainframe, and atlas trades it for short-lived access tokens.

```mermaid
sequenceDiagram
  participant A as atlas (machine)
  participant M as Mainframe (szejo-bot)
  participant B as szejod (build)
  A->>M: POST /v1/bot/mainframe/token, Bearer szk_<key_id>_<secret>, {"scopes":["build:sandbox"],"audience":["build"]}
  M-->>A: AccessToken (token_use machine, <= 900 s)
  A->>B: POST /v1/build/sandboxes, Bearer <access token>, {"network":"none","egress_allowlist":[],"secret_refs":[]}
  B-->>A: 201 Sandbox {id, status, network: none}
  A->>B: POST /v1/build/sandboxes/{id}/exec {"argv":[...]}
  B-->>A: 200 SandboxExecResult
  A->>B: DELETE /v1/build/sandboxes/{id}
  B-->>A: 204
```

| Step | Rule |
|---|---|
| Key | Scoped to `build:sandbox` (plus atlas's own scopes). Sent only to the token endpoint; build answers a scoped key with 401 |
| Token | Request only the scopes the call needs and `audience: ["build"]`. Refresh before `exp`; never log it. A revoked `jti` is 401 at build within the revocation cache window |
| Create | The body may only restate the server's profile: `network: none`, no egress allowlist, no `secret_refs`, `image` / `user` / `workdir` / `idle_minutes` as the server has them. Anything else is 422; unknown fields are 422. Resource limits are the server's |
| Exec | `argv` only, no shell string, no TTY, no stdin. Output is capped at 1 MiB per stream; a run past the server's timeout returns exit 124 |
| Delete | Always, also after a failed exec. 404 if it is already gone |
| Audit | Each call appends one event (`build.sandbox.created`, `executed`, `removed`, or `build.auth.denied` / `build.request.rejected`) with atlas's machine as `data.actor`; its id is in `X-Szejo-Audit-Event` |

Runnable against the test Verifier and a fake runner (no Docker, no szejo-bot):

```bash
python tests/test_atlas_handshake.py
```

It starts a fake Mainframe on loopback that exchanges a dummy scoped key for a token signed with the published test key (`tests/fixtures/mainframe-test-key.json`), and szejod with a fake sandbox runner, then runs the four steps. `szejo scopes mint-test --key tests/fixtures/mainframe-test-key.json --scope build:sandbox` mints the same kind of token directly; it refuses any key that is not marked `test_only`, has a `test-` kid and an issuer on example.com. Real keys and tokens only ever come from Mainframe.

## Files

| File | What |
|---|---|
| `openapi.json` | The routes. OpenAPI 3.1 |
| `schemas/audit-event.v1.schema.json` | The audit event, same as `audit.json` entries |
| `schemas/audit-log.v1.schema.json` | The whole `audit.json` file |
| `../tests/test_api_contract.py` | Fails if a route lacks an event, auth or scope, or a secret-looking field appears |

## Decisions and open points

- Settled by sy, 7 Dec 2026: `vault://service/name#vN` for now. AWS-style ARNs may come later.
- szejo-bot accepts `build` and `atlas` as audit sources (szejo-bot PR 2).
- Atlas today uses tenant bearer tokens and unprefixed `/v1/*`. Moving to scoped keys and `/v1/atlas/*` is a follow-up in szejo-atlas.
- bot serves `/health`; build serves its `implemented` routes through szejod (`szejo daemon`). Routes marked cli-only or planned have no server yet.
- Draft 2 (8 Dec 2026): routes take the Mainframe access token only. The scoped key is exchanged at the token endpoint and is no longer accepted by other routes.

## Changing it

Contract first, in this repo, in its own PR. Then bot and atlas follow.

## Atlas checklist

What szejo-atlas changes to speak `szejo.api/v1`. Done in szejo-atlas, not here; build does not edit it.

- [ ] Drop tenant bearer tokens. Each atlas deployment is a Mainframe machine with a scoped key made by a person; the key lives in atlas's own secret store and is sent only to `POST /v1/bot/mainframe/token`.
- [ ] Trade the key for an access token per batch of calls (`audience` and `scopes` narrowed to the call), cache it until shortly before `exp`, never log or persist it.
- [ ] Verify incoming tokens on atlas's own routes the same way build does: JWKS and revocations from szejo-bot, `aud` contains `atlas`, `iss` matches, `x-token-use`, then `atlas:analyse` / `atlas:read`. No request header is identity.
- [ ] Move every route from unprefixed `/v1/*` to `/v1/atlas/*` as listed above (`analyses`, `analyses/{id}`, `verify`, `files/{sha256}/triage`, `usage`), keeping the verdict words `proven-malicious` and `not-proven`. Keep the old paths only as a short, announced redirect window.
- [ ] Replace service keys in config (for example a VirusTotal API key) with `vault://atlas/<name>#vN` references, read at use time through `POST /v1/bot/vault/read` with a token carrying `bot:vault:read:atlas`, held in memory only.
- [ ] Run untrusted samples through build: the handshake above (`build:sandbox`, `network: none`, no secrets, delete after). No Docker socket, no egress and no secret in atlas's sandbox calls.
- [ ] Append one audit event per route with the `x-audit-event` name in `openapi.json` (`atlas.analysis.submitted`, ...) and `source: atlas`, through szejo-bot's audit route once served, following the chain rule above.
- [ ] No CORS wildcard and no `X-Tenant`-style identity header (remove any that exist); the tenant is the token's `org`, and a token whose `org` does not own an analysis gets 404.
- [ ] Add a contract test in atlas that loads this `openapi.json` and checks its routes, events and scopes match.

## Audit chain conformance

```mermaid
flowchart LR
  G[generate_audit_vectors.py] --> V[conformance/audit-chain.v1.json]
  V --> B[build test]
  V --> T[bot test]
  V --> A[atlas test]
```

Build owns the vectors. Bot and atlas keep a byte-identical copy and each test pins the same sha256. Change the vectors here first, then update the copies and the pinned digest in all three repos.
