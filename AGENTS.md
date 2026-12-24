# szejo-build

Self-hosted push-to-preview deploys on hardware you own. README.md is the spec.

In a cloud session run `scripts/cloud-setup` first; it is safe to rerun.

Run `make check` before pushing and `make gate` before merge.

The API contract is `api/openapi.json`.

Both need a szejo-bot checkout at `../szejo-bot` or `SZEJO_BOT_CHECKOUT` for `pytest -m bot`.

`scripts/pr-shots <pr> name=url ...` posts phone and desktop screenshots of running pages on a PR.
