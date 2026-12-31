# API contract

`api/openapi.json` (`szejo.api/v1`, OpenAPI 3.1) is the one contract bot, mainframe, build, Atlas and the console share. It holds routes, scopes (`x-scopes`), audit event names (`x-audit-event`, `x-events`), `x-status` per route and the schemas. szejod serves exactly the build routes marked `implemented`; other services serve their own groups.

## Sub-features

- `contract-shape` every operation has a unique audit event, a known status and sink, declared scopes, the audit header on every response.
- `contract-scopes` person-only and never-delegable scopes are pinned; `build:approve` never on a scoped key.
- `contract-schemas` every schema is valid JSON Schema 2020-12 and local `$ref`s resolve.
- `contract-served` szejod's `SERVED` equals the implemented build routes.
- `contract-instances` real documents validate against their component schema.

## How to get to it (user POV)

- Another service, or the console, reads `api/openapi.json` at a pinned szejo-build commit and validates what it sends and receives.

## Driving it with szb and curl

Preconditions:

- `eval "$(szb env)"` in the worktree.

- **Contract tests.** `python3 -m pytest -q -p no:cacheprovider tests/test_api_contract.py tests/test_error_codes.py tests/test_scopes.py`. All pass; none needs Docker.
- **Served equals implemented.** `python3 -m pytest -q -p no:cacheprovider tests/test_server.py -k served_routes`. Passes.
- **Validate a real document.** `python3 -c 'import json, sys; from szejo.server import contract_validator; v = contract_validator(sys.argv[1]); errs = list(v.iter_errors(json.load(open(sys.argv[2])))); print(len(errs), [e.message for e in errs[:3]])' <Schema> <file.json>`. Prints `0 []` for a valid document. Feed it the real producer's output (a curl body, a built file), never a hand-written sample.
- **Route over HTTP.** For a newly implemented build route, drive it on `szb up` as in [szejod over HTTP](./szejod-http.md): status, body validated as above, one audit event.

## Gotchas

- A schema change can pass every test here and still break bot or Atlas, which pin this file. Name the consumers in the PR.
- `test_readme_does_not_restate_the_route_table` fails if `api/README.md` lists routes.
- `x-status: planned` routes are contract only: szejod answers 404 for them by design.
- Any change to this file waits for sy ([verify guide](../README.md)).
