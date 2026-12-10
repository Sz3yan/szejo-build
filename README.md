# szejo-build

Infra and guardrails for any coding agent, on hardware you own, where only a human can push to production.

## Install

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
```

`sops`, `age`, and Docker Compose must be on `PATH`.

## Run

```bash
szejo secrets init
szejo secrets check
export SZEJO_AGE_KEY_FILE="$PWD/tests/fixtures/age-test-key.txt"
szejo up
szejo status
szejo down
```

The age key is `$SZEJO_AGE_KEY_FILE`, or `~/.config/sops/age/keys.txt`. Copy a `.szejo/*.example.json` file to the matching local name before use. Plaintext `.szejo/secrets.json` stays untracked.

```bash
szejo sandbox create
szejo sandbox ls
szejo sandbox exec <id> -- id
szejo sandbox down <id>
szejo doctor
szejo discover
szejo register example-api
szejo network render
szejo env sync
szejo deploy example-api --plan
szejo audit verify
szejo daemon
```

`szejo daemon` (`szejod`) serves the implemented build routes on `127.0.0.1:8470`. `GET /v1/build/health` needs no token.

## Test

```bash
make check
```

## API contract

`api/openapi.json` is `szejo.api/v1`. See `api/README.md`.
