# CLI help and version

Users can inspect available commands and the installed package version without side effects.

## Sub-features

- `help-root` prints top-level usage and registered subcommands.
- `version` prints the package version string.

## How to get to it (user POV)

- Run `szejo --help` or `szejo -h`.
- Run `szejo --version`.

## Driving it with szejo CLI

Preconditions:

- `szejo` is on `PATH` from an editable install.
- Working directory is the repo root.

- **Help.** Run `szejo --help`. Exit code `0`. Stdout lists `up`, `down`, `status`, `sandbox`, `doctor`, `discover`, `register`, `network`, `env`, `secrets`, `deploy`, and `daemon`.
- **Version.** Run `szejo --version`. Exit code `0`. Stdout contains `szejo` and the version from `pyproject.toml`.
- **Proof.** Save both transcripts under `/tmp/verify-szejo-build/<run-id>/help.txt` and `version.txt`.

## Gotchas

- `szejo` with no args also prints help and exits 0; prefer `--help` for explicit proof.
- Do not require Docker for this feature.
