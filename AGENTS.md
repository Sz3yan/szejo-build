# szejo-build

Self-hosted push-to-preview deploys on hardware you own. README.md is the spec.

In a cloud session run `scripts/cloud-setup` first; it is safe to rerun.

Run `make check` before pushing and `make gate` before merge. Both need a szejo-bot checkout at `../szejo-bot` or `SZEJO_BOT_CHECKOUT`.

The API contract is `api/openapi.json`.

Verify with `.szejo/verify/szb check [base]` or `.szejo/bin/szejo check`, from any agent harness; see `.szejo/verify/README.md`.

`scripts/pr-shots <pr> name=url ...` posts phone and desktop screenshots on a PR.

| Rule | Enforced by |
| --- | --- |
| Lint, format, types | ruff, mypy, `scripts/mypy-ratchet` in `make gate` |
| No skipped tests | `tests/conftest.py`; `scripts/verdict` rejects a count above 0 |
| No code comments | `scripts/hygiene` |
| No secrets | gitleaks in `scripts/gate` |
| No environment drift | `make check-environment` |
| Guards have teeth | `scripts/probe`, `probes.json` |
| Machine-readable evidence | `scripts/verdict` writes `verdict.json`; `scripts/merge-verdict` combines gate, checks, and review per HEAD SHA |
| Versioned shared kit | `scripts/kit-release`, `scripts/kit-bootstrap`, `scripts/kit-rollout`, `.szejo/kit.json` |
| Post-merge deploy smoke | `scripts/deploy-smoke`, `.szejo/smoke.json` |
| Gate machinery and `tests/**` | `scripts/gate-protected` |
| Sy-only paths wait for sy | `scripts/merge-class`, `.szejo/merge-class.json` |
| Verification is harness-agnostic | `.szejo/verify/`; `tests/test_agent_text.py` bans `.claude/skills/` |
| Public repo: no personal hosts, addresses or machines | `scripts/hygiene`, Bugbot |
| Never merge your own PR | this rule; `make merge` refuses sy-only PRs |
