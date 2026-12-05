# `.szejo/` layout

The CLI finds this directory by walking parents of the current working directory
until it sees a folder named `.szejo`. That folder's parent is the repo root.

## Committed vs local

| Path | Role |
| --- | --- |
| `*.example.json` | Committed plaintext templates. Safe for a public repo. |
| `*.example.sops.json` / `*.example.sops.yaml` | Committed sops-encrypted examples. |
| `*.json` (no `.example`) | Local/runtime configs and plaintext secrets. Gitignored. |
| `secrets.sops.json` | Local encrypted secrets file. Gitignored. |
| `environment.json` | Shared Cursor cloud-agent environment. Committed on purpose; source for `make environment`. |

Commands that write under `.szejo/` must be idempotent: re-running them with the
same inputs leaves the same files.

## Secrets contract

Plaintext shape (`secrets.json` / `secrets.example.json`): a JSON object of string
keys to string values (dummy example: `{"example_token": "not-a-real-secret"}`).

| File | Role |
| --- | --- |
| `secrets.example.json` | Committed dummy plaintext template. |
| `secrets.json` | Local plaintext secrets. Gitignored. Never commit. |
| `secrets.example.sops.json` | Committed encrypted example (test age key only). |
| `secrets.sops.json` | Local encrypted secrets. Gitignored. |

Encrypted files match `.szejo/*.sops.*`. Repo-root `.sops.yaml` only covers
`.szejo/*.example.sops.*` (test fixture recipient). Real files never use that rule:
`szejo secrets edit` derives the recipient from the local age key and passes
`--age` explicitly. `check` / `edit` fail closed if a non-example sops file is
encrypted to the public test fixture recipient.

Age private key resolution:

1. `$SZEJO_AGE_KEY_FILE` when set
2. else sops default `~/.config/sops/age/keys.txt`

`szejo secrets init` creates that key file if missing (never overwrites, never prints
the private key). The private key under `tests/fixtures/age-test-key.txt` is a
labelled throwaway test fixture for decrypting the committed example only.

## Other examples

- `network.example.json` — host and egress shape for later `szejo network` commands
- `sandbox.example.json` — sandbox defaults for later `szejo sandbox`

Copy an example to the non-example name only on a machine you control. Never
commit real hostnames, IPs, keys, or tokens.
