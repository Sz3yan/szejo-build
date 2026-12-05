# Stub commands

Unfinished surfaces are registered now so later PRs fill them in. Each stub discovers `.szejo/`, then exits non-zero with a clear message.

## Sub-features

- `stub-leaf` covers `up`, `sandbox`, `doctor`, `discover`, `register`, `deploy`.
- `stub-nested` covers `network render` and `env sync`.
- `stub-group-help` covers bare `network` and `env` requiring a subcommand.
- `stub-daemon` covers `szejo daemon` / `szejod` waiting until SIGTERM.

## How to get to it (user POV)

- Run `szejo <command>` for a leaf stub.
- Run `szejo network render` or `szejo env sync`.
- Run `szejo daemon` and stop it with SIGTERM.

## Driving it with szejo CLI

Preconditions:

- Editable install complete.
- Cwd is the repo root (so `.szejo/` discovery succeeds).

- **Leaf stub.** Run `szejo up`. Exit code `1`. Stderr contains `not implemented yet`.
- **Nested stub.** Run `szejo network render`. Exit code `1`. Stderr contains `not implemented yet`.
- **Group without subcommand.** Run `szejo network`. Exit code `1`. Stderr shows usage for `network`.
- **Daemon.** Start `szejo daemon` in the background, send SIGTERM to that PID, wait for exit code `0`.
- **Proof.** Save transcripts and the daemon exit code under `/tmp/verify-szejo-build/<run-id>/stubs/`.

## Gotchas

- Stubs must not create files under `.szejo/`.
- Discovery failure from a directory without `.szejo/` also exits 1; assert the message distinguishes that case.
