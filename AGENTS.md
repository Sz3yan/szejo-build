# szejo-build

Self-hosted push-to-preview deploys on hardware you own. README.md is the spec.

In a cloud session run `scripts/cloud-setup` first; it is safe to rerun.

Run `make check` before pushing and `make gate` before merge.

The API contract is `api/openapi.json`.

With szejo-bot attached, `scripts/live-bot up <its checkout>` and `. /tmp/szejo-live-bot/bot.env` let `pytest -m bot` run; `scripts/live-bot down` cleans up.

`scripts/pr-shots <pr> name=url ...` posts phone and desktop screenshots of running pages on a PR.
