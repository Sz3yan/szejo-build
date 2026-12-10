# Agent rules for szejo-build

- Drive the `szejo` command you changed. The gate does not know which surface you touched.
- Prefer the simplest thing that works. Commands must be idempotent.
- Do not push to `main`. Do not force-push. Merge only through `make ship` or `make merge` after the local gate. A change to the gate, its config, or a deleted test stays a draft until the maintainer merges it on GitHub. There is no override.
- Do not bypass the pre-push hook, do not add a real gitleaks hit to `.gitleaksignore`, and do not post the `local-gate` status by hand.
- Contract changes go in `api/` first, in their own PR. Do not invent an endpoint, field, or audit event name. Request headers are never identity.
- Without a Docker daemon, call the egress tests and any `docker`-marked test inconclusive. Do not skip or delete them.
- On the host, run the Docker checks, `szejo up` / `down` / `status` against a compose stack, and `szejo secrets edit` with a real age key. Nightly scheduling is a szejo-bot job (`POST /v1/bot/jobs`), not a host agent.
