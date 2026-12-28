# szejo-build verification map

The maintained source for proving szejo-build's user-facing behaviour. Read this index, then use the feature file that matches the diff.

## Baseline preconditions

- Run from the worktree under test, or set `SZB_REPO` to it. `szb` is `.szejo/verify/szb`.
- `szb check <base>` passed or showed only the inconclusive causes [the verify guide](../README.md) lists.
- For HTTP journeys, `szb up <name>` printed a URL and `szb doctor <name>` printed no `FAIL`. Source `/tmp/verify-szejo-build/<name>/run.env`.
- For CLI journeys, a fresh `mktemp -d` host dir and `eval "$(szb env)"`.

## Driving conventions

- Send every HTTP call with `curl -s -D <evidence>/<step>.headers -o <evidence>/<step>.json -w '%{http_code}'` so status, headers and body are all kept.
- Use `szb token` for tokens. Never put a real Mainframe token in a command or a file.
- Read back state through another route or `szejo audit tail` in `$SZB_HOST`; a 200 alone proves nothing about side effects.
- One `szb up` per proof. Do not reuse another run's instance.

## Proof and skip reporting

- HTTP proof: command, status, body, the `X-Szejo-Audit-Event` id and the matching audit line.
- CLI proof: command, stdout, stderr, exit code.
- A journey that needs Docker, gitleaks, sops or a live szejo-bot runs here once `scripts/cloud-setup` is ready and a szejo-bot checkout is present. If one cannot run, report it as not run, naming the missing tool. Never report it as passed through another path.

## Feature entry contract

Each file has an H1, one paragraph, then `Sub-features`, `How to get to it (user POV)`, `Driving it with szb and curl`, `Gotchas`.

## Features

- [Checks and tests](./checks.md): `make check`, `make gate`, pytest and its markers, the base comparison.
- [szejod over HTTP](./szejod-http.md): health, auth, scopes, denials and the audit chain.
- [CLI story](./cli-story.md): `szejo` help, init, status, deploys, logs, metrics, promote, rollback.
- [API contract](./api-contract.md): `api/openapi.json`, its schemas and the contract tests.
- [Sandbox](./sandbox.md): `szejo sandbox` create, exec, limits, egress and down.
- [Secrets](./secrets.md): `szejo secrets` init, check, decrypt and the plaintext refusal, with a throwaway key.
- [Console](./console.md): the page szejod serves from `ui/`, `GET /v1/build/apps`, the Security part's bot reads, and the synced szejo-ui look.
- [Shared gate kit](./kit.md): `kit-release`, `.szejo/kit.json`, `kit-bootstrap`, `kit-rollout`, `merge-verdict` and `deploy-smoke`.
