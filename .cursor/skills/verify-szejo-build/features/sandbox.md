# Sandbox (`szejo sandbox`)

Hardened throwaway containers with network fully off. State is recovered from
Docker labels (no parallel szejo state file).

## Sub-features

- `sandbox-create` creates or claims a warm pool container; idempotent on `--id`.
- `sandbox-exec-attach` streams stdio; refreshes idle touch stamp.
- `sandbox-interrupt` sends SIGINT to non-keepalive processes in the container.
- `sandbox-reap` stops containers idle longer than `idle_minutes` (cron-safe).
- `sandbox-down` removes container + workspace volume; safe twice.
- `sandbox-ls` lists records derived from labels.
- `sandbox-pool-fill` ensures `pool.size` warm containers.
- `sandbox-hardening` enforces non-root, read-only root, cap-drop, no-new-privileges,
  resource limits, `--network none`; weaker specs fail at parse time.
- `sandbox-audit` appends one JSONL `AuditEvent` per lifecycle action.
- `sandbox-escape` pytest mark `docker` proves guardrails fail closed from inside.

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
- **Down twice.** `szejo sandbox down <id>` then again; both exit `0`.
- **Inspect.** `docker inspect szejo-<id>` shows `NetworkMode=none`, `ReadonlyRootfs`, `CapDrop=ALL`, `no-new-privileges`, non-root user.
- **Audit.** `.szejo/audit.json` (or the path in the spec) has JSON lines for create/exec/interrupt/reap/down.
- **Escape suite.** `pytest tests/test_sandbox_escape.py -m docker` runs (not skipped) when Docker is up.
- **Proof.** Save transcripts under `/tmp/verify-szejo-build/<run-id>/sandbox/`.

## Gotchas

- Spec falls back to `.szejo/sandbox.example.json` when `.szejo/sandbox.json` is absent.
- `egress_allowlist` is accepted but unused while `network` is `none`.
- Escape image builds from `tests/fixtures/sandbox-escape/Dockerfile` on first run.
- Docker unavailable: report this feature INCONCLUSIVE; still run parse-refusal unit tests via `make check`.
