# Secrets (sops+age)

Bootstrap for local age keys and committed encrypted examples. Dummy values only in this public repo.

## Sub-features

- `secrets-init` creates `$SZEJO_AGE_KEY_FILE` or `~/.config/sops/age/keys.txt` when missing; second run is a no-op; private key is never printed.
- `secrets-check` decrypts every committed `.szejo/*.sops.*` with the configured key, fails if plaintext `.szejo/secrets.json` is tracked, and fails if a non-example sops file is encrypted to the public test fixture recipient.
- `secrets-decrypt` writes plaintext to a temp file by default, or to `--output` / `--stdout` when asked.
- `secrets-edit` wraps `sops`; for non-example files it passes `--age` from the local key and refuses fixture-recipient files.
- `secrets-ignore` keeps local `.szejo/secrets.json` gitignored.
- `.sops.yaml` creation rules cover `.szejo/*.example.sops.*` only.

## How to get to it (user POV)

- Run `szejo secrets init`.
- Run `szejo secrets check` with `SZEJO_AGE_KEY_FILE=tests/fixtures/age-test-key.txt` for the committed example.
- Run `szejo secrets decrypt --stdout .szejo/secrets.example.sops.json`.

## Driving it with szejo CLI

Preconditions:

- `sops` 3.13.3 and `age` 1.2.1 on `PATH`.
- Editable install complete.
- For check/decrypt of the example: `export SZEJO_AGE_KEY_FILE="$PWD/tests/fixtures/age-test-key.txt"`.

- **Init twice.** Point `SZEJO_AGE_KEY_FILE` at a temp path. First `szejo secrets init` creates the key and prints only the public key. Second run prints that the key is already present. Exit `0` both times. Assert `AGE-SECRET-KEY-` is absent from stdout/stderr.
- **Check fixture.** `szejo secrets check` exits `0` and prints `secrets check passed`.
- **Negative tracked plaintext.** In a throwaway git repo with `.szejo/secrets.json` force-added, `szejo secrets check` exits `1` and mentions a tracked plaintext secret file.
- **Negative decrypt.** Point `SZEJO_AGE_KEY_FILE` at a fresh unrelated age key; `szejo secrets check` exits `1` with decrypt failure.
- **Negative fixture recipient on real file.** Copy the example sops blob to `.szejo/secrets.sops.json`; `szejo secrets check` and `szejo secrets edit` exit `1` mentioning the test fixture recipient.
- **Real encrypt.** With a local age key and a non-interactive `EDITOR`, `szejo secrets edit .szejo/secrets.sops.json` writes a file whose `sops.age[].recipient` is the local public key (not the fixture).
- **Ignore.** Create `.szejo/secrets.json` from the example; `git status --ignored` lists it under ignored files.
- **Help.** `szejo --help` lists `secrets`.
- **Proof.** Save transcripts under `/tmp/verify-szejo-build/<run-id>/secrets/`.

## Gotchas

- The fixture private key under `tests/fixtures/age-test-key.txt` is throwaway and labelled as such. Never use it for real secrets.
- Default decrypt must not dump plaintext to the terminal unless `--stdout` is set.
- Real host secrets stay local; do not commit `.szejo/secrets.json` or a non-example `.sops` file in this public repo.
