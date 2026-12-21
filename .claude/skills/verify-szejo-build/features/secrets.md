# Secrets

`szejo secrets` keeps an app's secrets as sops files encrypted to the box's age key, and refuses plaintext secrets in git. Use only a throwaway key and made-up values to verify it. Never open a real `.szejo/*.sops.*` file or a real age key.

## Sub-features

- `secrets-init` creates the local age key once and never overwrites it.
- `secrets-check` passes when every committed sops file decrypts, and fails on any tracked plaintext secret file.
- `secrets-decrypt` prints a sops file to stdout, a temp file or `--output`.
- `secrets-edit` opens a sops file in sops.

## How to get to it (user POV)

- `szejo secrets <command>` in a git checkout with `.szejo/`.

## Driving it with szb and curl

Preconditions:

- sops and age on PATH (`scripts/cloud-setup` installs them).
- A scratch git repo and a scratch HOME, so the real key is never touched: `S=$(mktemp -d); cd $S; git init -q; mkdir .szejo; cp -r <repo>/.szejo/schemas .szejo/; export HOME=$S/home`.

Steps:

- **Init.** `szejo secrets init` prints `created age key at $HOME/.config/sops/age/keys.txt` and its public key, exit 0. The file mode is 600.
- **Encrypt a made-up value.** Write `{"DEMO_TOKEN": "demo-value-not-a-secret"}` to a temp file. Run `sops -e --age <public key> --input-type json --output-type json <temp> > .szejo/secrets.sops.json`, then delete the temp file and commit the sops file. `grep -c demo-value .szejo/secrets.sops.json` prints `0`.
- **Check passes.** `szejo secrets check` prints `ok: .szejo/secrets.sops.json` and `secrets check passed`, exit 0.
- **Decrypt.** `szejo secrets decrypt .szejo/secrets.sops.json --stdout` prints the made-up value, exit 0.
- **Plaintext refused.** Track a plaintext file with `git add -f .szejo/secrets.json`. `szejo secrets check` then prints `plaintext secret file is tracked by git: .szejo/secrets.json`, exit 1.
- **Cleanup.** `rm -rf $S`. It held only the throwaway key.

## Gotchas

- `tests/test_secrets.py` and `tests/test_vault_ref.py` use the labelled fixture key `tests/fixtures/age-test-key.txt`. `secrets check` refuses files encrypted to it, so it can never pass for a real file.
- Without sops on PATH those tests used to skip. Now they fail, so run `scripts/cloud-setup` first.
