# szejod over HTTP

szejod serves the build routes whose `x-status` is `implemented` in `api/openapi.json`. Every call except health needs a Mainframe token with the route's scope, and every call except health, allowed, denied or rejected, appends one event to the hash-chained audit log. Health is public and writes a log line, not a chain event.

## Sub-features

- `http-health` `GET /v1/build/health` is public, 200 `{"status": "ok"}`, no chain event.
- `http-auth` no token 401 `missing_token`; revoked token 401 `revoked_token`; wrong scope 403 `insufficient_scope`.
- `http-doctor` `GET /v1/build/doctor` with `build:doctor` returns the doctor report.
- `http-approve-gate` `build:approve` is refused unless it is a person token with a fresh step-up.
- `http-reject` unknown path 404 `not_found`; known path, wrong method 405 `method_not_allowed`.
- `http-audit` every call except health appends exactly one event; the chain verifies.

## How to get to it (user POV)

- bot, Atlas and the console call szejod on loopback or through Envoy, with a token from szejo-bot's Mainframe.
- On the box: `szejod` (or `szejo daemon`), default `127.0.0.1:8470`.

## Driving it with szb and curl

Preconditions:

- `szb up <name>` ready, `szb doctor <name>` clean, `run.env` sourced.

- **Health.** `curl -s -i "$SZB_URL/v1/build/health"`. 200, `Server: szejod`, body `{"status": "ok"}`. `szejo audit tail` in `$SZB_HOST` shows no new event.
- **No token.** `curl -s -w '%{http_code}' "$SZB_URL/v1/build/doctor"`. 401, `missing_token`, one `build.auth.denied` event.
- **Wrong scope.** Same with `-H "Authorization: Bearer $(szb token build:sandbox)"`. 403 `insufficient_scope`.
- **Doctor.** Same with `$(szb token build:doctor)`. 200, `{"ok": true, "checks": [{"name": "bot.json", "ok": true}]}`, one `build.doctor.ran` event whose `actor.jti` is the token's.
- **Revoked.** Append `{"jti": "<the token's jti>"}` to the `revoked` list in `/tmp/verify-szejo-build/<name>/mf/v1/bot/mainframe/revocations` (the stub caches nothing). A bare string is ignored, so the call still answers 200. Repeat the doctor call. 401 `revoked_token`.
- **Approve needs step-up.** `curl -s -X POST -H "Authorization: Bearer $(szb token --person build:approve)" "$SZB_URL/v1/build/deploys/x/approve"`. 401 `invalid_token`, "needs a person token from a passkey step-up".
- **Bad method and path.** `curl -X POST "$SZB_URL/v1/build/health"` gives 405; `curl "$SZB_URL/v1/build/nope"` gives 404. Each appends one `build.request.rejected`.
- **Chain.** `szb doctor <name>` ends with `audit: ok, N events, chain intact`, N equal to the calls you made other than health.

## Gotchas

- Services, sandboxes and deploy apply or rollback answer 500 `runtime_failed` from the scratch host: they need a sandbox profile, discovered clients, a deploy proposal (gitleaks) and Docker. Report them as not run here.
- `jwks_cache_seconds` and `revocations_cache_seconds` are 0 in the stub so edits take effect at once. The shipped defaults are 300 and 30.
- A route missing from `SERVED` in `src/szejo/server.py` answers 404 even when the contract lists it. `test_served_routes_are_exactly_the_implemented_build_routes` keeps the two in step.
