# szejo-build

Self-hosted push-to-preview deploys on hardware you own. README.md is the spec.

In a cloud session run `scripts/cloud-setup` first; it is safe to rerun.

Run `make check` before pushing and `make gate` before merge.

The API contract is `api/openapi.json`.

To run the two `-m bot` tests too, attach szejo-bot, then `scripts/live-bot up <szejo-bot checkout>`, `. /tmp/szejo-live-bot/bot.env`, `python3 -m pytest -m bot`, and `scripts/live-bot down`. It starts a throwaway bot with its own keys and a test token; nothing real is used.
