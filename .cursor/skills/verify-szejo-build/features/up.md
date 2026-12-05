# Local stack (`szejo up` / `down` / `status`)

Bring up the repo-root compose file with secrets injected only into the compose process environment.

## Sub-features

- `up-check-first` runs secrets check and exits nonzero before any container starts when decrypt fails.
- `up-inject-env` decrypts sops in memory, uppercases keys, and passes them as process env to `docker compose up -d --wait` (no plaintext file).
- `up-idempotent` converges on the same running containers when re-run.
- `status-health` shows services and health.
- `down-idempotent` stops/removes the stack and exits 0 when already down.
- `hello-proof` serves whether `EXAMPLE_TOKEN` is set (or a hash), never the raw value.

## How to get to it (user POV)

- From the repo root with Docker running: `export SZEJO_AGE_KEY_FILE="$PWD/tests/fixtures/age-test-key.txt"`
- Run `szejo up`, then `szejo status`, then `szejo down`.

## Driving it with szejo CLI

Preconditions:

- Editable install complete.
- `sops` / `age` on `PATH`; Docker daemon reachable (`docker info`).
- `SZEJO_AGE_KEY_FILE` points at `tests/fixtures/age-test-key.txt` for the committed example.

- **Up.** `szejo up` exits `0`. `szejo status` shows `hello` healthy.
- **Idempotent up.** Capture `docker ps -q --filter name=szejo-build` before and after a second `szejo up`; container IDs match.
- **No plaintext on disk.** After `up`, `grep -R not-a-real-secret` over the repo (excluding the committed plaintext example) and `/tmp` finds no decrypted dump from `up`.
- **Env reached container.** `curl -s http://127.0.0.1:18080/` (or compose exec wget) shows `EXAMPLE_TOKEN=set` and does not contain `not-a-real-secret`.
- **Negative secrets.** With a fresh unrelated age key, `szejo up` exits nonzero mentioning decrypt failure; container list for `szejo-build` is unchanged.
- **Down twice.** `szejo down` then `szejo down` both exit `0`.
- **Proof.** Save transcripts under `/tmp/verify-szejo-build/<run-id>/up/`.

## Gotchas

- Compose file is always `szejo-build.docker-compose.yaml` at the repo root found via `.szejo/`.
- Injection is by uppercase name into the compose process env; services must list the variable under `environment`.
- Docker unavailable: report this feature INCONCLUSIVE; still run `make check` and the wrong-key fail-closed drive (no daemon required for that path once compose resolution succeeds—wrong key fails at secrets check).
