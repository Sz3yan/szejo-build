# `.szejo` discovery

The CLI locates repo config by walking parents for a `.szejo/` directory.

## Sub-features

- `discover-repo` resolves `.szejo/` from the repo root and nested paths under it.
- `discover-miss` fails clearly when no `.szejo/` exists above cwd.
- `discover-ignore` keeps real non-example JSON configs out of git.

## How to get to it (user POV)

- Run any stub command from inside the repo.
- Run a stub from a temp directory with no `.szejo/`.
- Create a local `.szejo/network.json` and inspect `git status --ignored`.

## Driving it with szejo CLI

Preconditions:

- Editable install complete.
- Committed examples exist under `.szejo/*.example.json`.

- **Repo hit.** From repo root, run `szejo doctor`. Exit code `1` with `not implemented yet` (discovery succeeded).
- **Nested hit.** From `tests/`, run `szejo doctor`. Same stub outcome.
- **Miss.** From an empty temp dir, run `szejo doctor`. Exit code `1` with `no .szejo/` in stderr.
- **Ignore.** Copy `.szejo/network.example.json` to `.szejo/network.json`, run `git status --ignored`, confirm `network.json` is ignored, then delete the copy.
- **Proof.** Save transcripts under `/tmp/verify-szejo-build/<run-id>/discovery/`.

## Gotchas

- `environment.json` is committed on purpose; do not expect it to be ignored.
- Only assert ignore behavior for non-example `*.json` files you create locally.
