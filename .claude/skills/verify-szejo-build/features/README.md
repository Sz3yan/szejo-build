# szejo-build verification map

Maintained source for verifying user-facing `szejo` behavior. Read this index, then the matching feature file.

## Baseline preconditions

- Repo root contains `.szejo/` with committed `environment.json` and `*.example.json`.
- Dev install completed: `pip install -e '.[dev]'` so `szejo` is on `PATH`.
- Run drives from the repo root unless a feature says otherwise.
- Never treat a stub "not implemented yet" as a product success; for stubs, exit code 1 plus that message is the expected proof.
- `up` / `down` / `status` are real commands; do not treat them as stubs.

## Driving conventions

- Prefer `szejo` on `PATH`. Fallback: `python -m szejo`.
- Record stdout, stderr, and exit code for every command.
- Discovery walks parents for `.szejo/`; nested cwd inside the repo still resolves.

## Proof and skip reporting

- CLI proof includes the exact command and exit code.
- Mutation proof is not required for stubs; they must not write files.
- Report Docker-unavailable compose checks as INCONCLUSIVE for compose only; still run `make check`.

## Features

- [CLI help and version](./cli-help-version.md)
- [Stub commands](./stub-commands.md)
- [`.szejo` discovery](./szejo-discovery.md)
- [Secrets (sops+age)](./secrets.md)
- [Local stack (`up` / `down` / `status`)](./up.md)
- [Sandbox](./sandbox.md)
- [Network contract](./network-contract.md)
- [Merge gate `make check`](./make-check.md)
