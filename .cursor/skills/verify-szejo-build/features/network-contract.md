# Network contract

Schemas, `doctor`, `discover` / `register`, `network render`, and `env sync`.

## Sub-features

- `schema-validate` covers draft 2020-12 schemas under `.szejo/schemas/` and committed examples.
- `doctor` covers pass on present examples and fail with file / JSON path / reason.
- `discover-register` covers idempotent client writes, crash temp leftovers, public `pending`, missing status.
- `network-render` covers byte-identical Envoy ingress/egress output and reject on bad input.
- `env-sync` covers idempotent `szejo-build.env` from non-secret `.szejo/env.json`.

## How to get to it (user POV)

- Copy `.szejo/service.example.json` to `.szejo/service.json`.
- Run `szejo doctor`, `szejo discover`, `szejo register <id>`, `szejo network render`, `szejo env sync`.

## Driving it with szejo CLI

Preconditions:

- Editable install complete (`bin/szejo` or `szejo` on `PATH`).
- Example fixtures present; local `service.json` when exercising discover/register.

- **Doctor pass.** `bin/szejo doctor` exits `0` and prints `doctor passed`.
- **Doctor fail.** Break a mapped `.szejo` JSON file; doctor exits `1` and names file, path, reason.
- **Discover twice.** Run `bin/szejo discover` twice; `diff` of `network/clients` is empty.
- **Register.** `bin/szejo register example-api` writes one client file.
- **Render twice.** `bin/szejo network render` twice; `cmp` on `network/render/*.json` succeeds.
- **Env sync twice.** `bin/szejo env sync` twice; `cmp` on `szejo-build.env` succeeds.
- **Proof.** Save transcripts under `/tmp/verify-szejo-build/<run-id>/`.

## Gotchas

- Public exposure is always written `pending` by discover/register; only a human sets `approved`.
- Missing services are marked `status=missing`, never deleted.
- Secrets never pass through `env sync`.
