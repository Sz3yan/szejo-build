---
name: szejo-api
description: Change the szejo.api/v1 contract, or make atlas speak it. Use when editing api/ or the atlas client.
---

# szejo.api/v1

Edit `api/openapi.json` and the schemas. Do not add a second route list. Contract changes land here first, in their own PR. Bot and atlas follow.

## Atlas

Atlas does this work in szejo-atlas. Build does not edit that repo.

- Each deployment is a Mainframe machine. A person makes its scoped key. The key is sent only to `POST /v1/bot/mainframe/token`.
- Trade the key for an access token per batch (`audience` and `scopes` narrowed to the call). Cache it until shortly before `exp`. Never log or persist it.
- Verify tokens the way build does: JWKS, revocations, `aud` contains `atlas`, `iss`, `x-token-use`, then the route scope. No request header is identity.
- Serve atlas routes under `/v1/atlas/` as `openapi.json` lists them. Keep the verdict words `proven-malicious` and `not-proven`.
- Replace service keys with `vault://atlas/<name>#vN`, read through `POST /v1/bot/vault/read`, held in memory only.
- Run untrusted samples through build: `build:sandbox`, `network: none`, no secrets, delete after. No Docker socket and no egress on those calls.
- Append one audit event per route, using the `x-audit-event` name, `source: atlas`.
- No CORS wildcard. The tenant is the token's `org`.
- Pin this repo's `openapi.json` with a contract test on atlas's side.
