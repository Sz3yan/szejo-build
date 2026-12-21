# CLI story

The `szejo` CLI is the README's story: init a host, add a repo, watch it build each branch into a preview, promote with a typed app name, look back at deploys, logs and metrics, roll back. Hidden older commands (doctor, audit, deploy and others) still run.

## Sub-features

- `cli-help` `--help` lists only the story commands; `--version` prints `szejo 0.1.0`.
- `cli-init` writes `.szejo/build.json`, refuses a public or every-interface address, checks DNS.
- `cli-add` adds a public GitHub repo and prints its production and preview URLs.
- `cli-status` lists apps, branches, build and health state.
- `cli-deploys` lists releases from the audit log and checks the chain.
- `cli-metrics` and `cli-logs` read samples and logs kept on the box.
- `cli-watch`, `cli-promote`, `cli-rollback` build, run and switch releases (Docker, gitleaks).

## How to get to it (user POV)

- `szejo <command>` at the box's terminal, in a directory with `.szejo/`.

## Driving it with szb and curl

Preconditions:

- `eval "$(szb env)"`, then `H=$(mktemp -d); mkdir -p $H/.szejo; cp -r <repo>/.szejo/schemas $H/.szejo/; cd $H`.

- **Help.** `szejo --help`. Exit 0; lists init, add, watch, status, promote, deploys, logs, metrics, rollback; `szejo --version` prints `szejo 0.1.0`.
- **Init.** `szejo init --suffix build.example.internal --listen <a LAN address of this host> --port 8081`. Writes `.szejo/build.json`, the two address checks show ✓, DNS shows ✗ here, exit 1 because of DNS.
- **Init refuses every interface.** `szejo init --listen 0.0.0.0 --suffix build.example.internal`. Exit 1, "listening on every interface would expose apps beyond your network", `build.json` unchanged.
- **Empty status.** Before any add: `szejo status` prints `no apps yet: run szejo add owner/repo`, exit 0.
- **Add.** `szejo add Sz3yan/szejo-build` (public, reached through the proxy). Exit 0, prints production, previews and `watching every branch`. Then `szejo status` shows the app with `nothing promoted yet`.
- **The whole story, scripted.** Run `pytest tests/test_story.py`, which takes about 3 minutes. Through the real CLI with Docker, Envoy and gitleaks, it covers init, add, a preview per branch, promote typed at a terminal, a broken release refused, a wrong approval refused, a pushed token refused by the secret scan, rollback, metrics from real traffic, deploys and logs. It moves only the router's name and ports. Read the test for each step's exact output.
- **Deploys and metrics with no releases.** `szejo deploys <app>` prints `has no releases yet` and `history is intact ✓ (0 events in the audit log)`, exit 0. `szejo metrics <app>` prints `has nothing running`, exit 0.

## Gotchas

- Without `.szejo/` in or above the cwd every command exits 1 with `no .szejo/ directory found`. Without `.szejo/schemas` init cannot validate.
- `szejo watch`, `promote`, `rollback`, `logs` and any journey after a build need Docker and gitleaks, which `scripts/cloud-setup` provides. Without them a build records `failed: gitleaks not found`.
- `bin/szejo` runs `python3 -m szejo`, so `szb env`'s `PYTHONPATH` must be set or it fails with `No module named szejo`.
- Never run the story in the repo's own root: init would rewrite the repo's `.szejo/build.json`.
