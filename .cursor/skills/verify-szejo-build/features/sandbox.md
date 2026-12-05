# Sandbox (`szejo sandbox`)

Hardened throwaway containers. Default network is fully off (`network: none`).
Optional `network: egress-proxy` attaches each sandbox to an internal Docker
network and an Envoy forward proxy allowlisted by domain, method, and path.
State is recovered from Docker labels (no parallel szejo state file).

## Sub-features

- `sandbox-create` creates or claims a warm pool container; idempotent on `--id`.
- `sandbox-exec-attach` streams stdio; refreshes idle touch stamp; syncs egress audit.
- `sandbox-interrupt` sends SIGINT to non-keepalive processes in the container.
- `sandbox-reap` stops containers idle longer than `idle_minutes` (cron-safe).
- `sandbox-down` removes container + workspace volume; with egress-proxy also
  removes the per-sandbox internal network and Envoy proxy once unused; safe twice.
- `sandbox-ls` lists records derived from labels.
- `sandbox-pool-fill` ensures `pool.size` warm containers.
- `sandbox-hardening` enforces non-root, read-only root, cap-drop, no-new-privileges,
  resource limits; `network` must be `none` or `egress-proxy`; weaker specs fail at parse.
- `sandbox-audit` appends one JSONL `AuditEvent` per lifecycle action and per
  egress allow/deny (`sandbox.egress.allow` / `sandbox.egress.deny`).
- `sandbox-escape` pytest mark `docker` proves guardrails fail closed from inside.
- `sandbox-egress` pytest mark `docker` proves default-deny proxy allowlisting
  against a local upstream (not the live internet).

## Egress rules

`egress_allowlist` is a list of `EgressRule` objects:

| Field | Meaning |
| --- | --- |
| `domain` | Exact hostname or `*.` suffix match. Bare `*` is refused. |
| `methods` | HTTP methods for plain HTTP. Do not put `CONNECT` here. |
| `paths` | Path prefixes for plain HTTP. |
| `https_connect` | When true, also allow `CONNECT` to `domain:443`. |

Method and path filters apply to plain HTTP. They apply to HTTPS only when you
set `https_connect` for host allowlisting; szejo never MITM's TLS, so method and
path inside HTTPS are not visible and are not enforced.

Old string-list allowlists are rejected with a clear parse error.

## How to get to it (user POV)

- From the repo root with Docker running: `szejo sandbox create`
- Run commands with `szejo sandbox exec <id> -- …`
- Clean up with `szejo sandbox down <id>`

## Driving it with szejo CLI

Preconditions:

- Editable install complete.
- Docker daemon reachable (`docker info`).
- Cwd is the repo root (`.szejo/` discovery).

- **Create / exec.** `szejo sandbox create` prints an id. `szejo sandbox exec <id> -- id && touch /x` shows non-root and read-only failure on `/`.
- **Interrupt.** Start `szejo sandbox exec <id> -- sleep 60` in the background; `szejo sandbox interrupt <id>` makes sleep exit nonzero.
- **List / reap.** `szejo sandbox ls` shows the id. With `--idle-minutes 0`, `szejo sandbox reap` stops idle containers.
- **Down twice.** `szejo sandbox down <id>` then again; both exit `0`. Proxy and internal network are gone afterwards in egress-proxy mode.
- **Inspect.** `docker inspect szejo-<id>` shows `ReadonlyRootfs`, `CapDrop=ALL`, `no-new-privileges`, non-root user. `NetworkMode` is `none` or the internal `szejo-<id>-net`.
- **Egress.** Set `"network": "egress-proxy"` and rule objects in sandbox.json. Sandbox gets `HTTP_PROXY`/`HTTPS_PROXY` to Envoy. Allowed curls succeed; others get 403; direct TCP/DNS bypass fails.
- **Audit.** `.szejo/audit.json` (or the path in the spec) has JSON lines for create/exec/interrupt/reap/down and egress allow/deny.
- **Escape suite.** `pytest tests/test_sandbox_escape.py -m docker` runs (not skipped) when Docker is up.
- **Egress suite.** `pytest tests/test_sandbox_egress.py -m docker` runs (not skipped) when Docker is up.
- **Proof.** Save transcripts under `/tmp/verify-szejo-build/<run-id>/sandbox/`.

## Gotchas

- Spec falls back to `.szejo/sandbox.example.json` when `.szejo/sandbox.json` is absent.
- Escape image builds from `tests/fixtures/sandbox-escape/Dockerfile` on first run.
- Egress image builds from `tests/fixtures/sandbox-egress/Dockerfile`; upstream is a local nginx on `szejo-egress`.
- Envoy config under `.szejo/envoy/<id>/envoy.json` is rendered deterministically (byte-identical for the same rules).
- Docker unavailable: report this feature INCONCLUSIVE; still run parse-refusal unit tests via `make check`.
