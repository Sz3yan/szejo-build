# Agent rules for szejo-build

- Verify every change with `make check`.
- Also run the changed surface via the real CLI: `szejo ...` (help, version, or the stub/command you touched).
- No code comments. Docstrings only when a public CLI help string needs them (argparse `help=` / description).
- This repository is public. Never add real secrets, keys, tokens, hostnames, or IPs. Use `example.com` and other obvious placeholders.
- Do not push to `main`. Open a PR. Do not force-push. Do not merge.
- Prefer the simplest thing that works. Commands must be idempotent.
- Keep `.szejo/environment.json` and `make environment` / `make check-environment` working.
- The shared API contract `szejo.api/v1` lives in `api/`. Change it first, in its own PR; `make check` must pass its tests.
