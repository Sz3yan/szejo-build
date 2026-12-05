# Merge gate `make check`

Every PR must pass the single verification command `make check`.

## Sub-features

- `check-ruff` runs `ruff check` and `ruff format --check` on `src` and `tests`.
- `check-pytest` runs the CLI and discovery tests.
- `check-environment` ensures `.cursor/environment.json` matches `.szejo/environment.json`.

## How to get to it (user POV)

- From the repo root, with the dev environment installed, run `make check`.

## Driving it with szejo CLI

Preconditions:

- `pip install -e '.[dev]'` so `ruff` and `pytest` are on `PATH`.
- `.szejo/environment.json` and `.cursor/environment.json` are in sync.

- **Gate.** Run `make check`. Exit code `0`.
- **Compose (optional).** If Docker works, run `docker compose -f szejo-build.docker-compose.yaml config` and require exit code `0`.
- **Proof.** Save the full `make check` transcript under `/tmp/verify-szejo-build/<run-id>/make-check.txt`.

## Gotchas

- `make check` fails if ruff, pytest, or environment sync fails; fix the first failure before re-running.
- Docker is not required for `make check`; note compose status separately when unavailable.
