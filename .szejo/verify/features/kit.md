# Shared gate kit

The gate scripts that every SZEJO repo uses, packed as a versioned kit. `scripts/kit-release` builds a release tarball, a consumer repo pins it in `.szejo/kit.json`, `scripts/kit-bootstrap` runs a pinned kit script, `scripts/kit-rollout` checks or bumps the pin across repos, `scripts/merge-verdict` decides per HEAD whether a PR may merge, and `scripts/deploy-smoke` checks live pages after a merge. All of these are sy-only paths in `.szejo/merge-class.json`.

## Sub-features

- `kit-release build <kit-vX.Y.Z> [--out-dir D]`: writes `szejo-kit-<version>.tar.gz` and its `.sha256`, and prints JSON with the version, sha256 and file count. `make kit-release VERSION=<v>` runs it.
- `kit-release verify <tarball> --sha256 <hex>`: exit 0 when the tarball matches; otherwise `tarball sha256 mismatch`, exit non-zero.
- `.szejo/kit.json` in a consumer: `{"kit": {"version": "kit-vX.Y.Z", "sha256": "<64 hex>", "repo": "Sz3yan/szejo-build"}}`.
- `kit-bootstrap <script> [args]`: refuses a name with `/` or `..`, reads `.szejo/kit.json`, and runs that script from the pinned, checksummed kit.
- `kit-rollout status|bump --version --sha256 --repo <checkout>`: reports each repo's state (`unconfigured` with no `.szejo/kit.json`). `bump --apply` rewrites an existing pin in the working tree only, with no branch and no commit; committing on `kit/bump-<version>`, pushing, and opening the PR all require `--apply --open-pr`.
- `merge-verdict --repo --head <sha> --gate-verdict <file> [--checks-json F] [--review-json F]`: one `szejo.merge-verdict` JSON per head: `status`, `merge_ready`, `reasons`, and the gate, checks and review parts.
- `deploy-smoke [--config .szejo/smoke.json]`: each target has `name`, `url` (http or https), optional `expect_status` (200), `expect_body_contains`, `expect_header`, `retries`, `timeout_seconds`. Redirects are not followed. Prints a `szejo.smoke-verdict`; exit 0 only when every target passed.

## How to get to it (user POV)

- sy cuts a release with `make kit-release VERSION=kit-vX.Y.Z`; publishing it as a release or tag is sy's.
- A consumer repo (szejo-bot, Atlas, the portfolio) commits `.szejo/kit.json` once by hand, then `kit-rollout bump` moves it to later releases.

## Driving it with szb and curl

Run these in a separate clone (`git clone <repo> /tmp/kitclone`), never in the worktree `szb check` is using, and on a copy of any consumer repo, never its real checkout.

- **Build and verify a throwaway release.** `python3 -I scripts/kit-release build kit-v0.0.1 --out-dir /tmp/kitout` lists both files and prints a sha256. `kit-release verify` with that sha256 exits 0; with 64 zeros it prints `tarball sha256 mismatch`.
- **Rollout status.** `python3 -I scripts/kit-rollout status --version kit-v0.0.1 --sha256 <hex> --repo /tmp/botcopy` shows `"state": "unconfigured"` for a repo without `.szejo/kit.json`. `bump --apply` changes nothing there: the first pin is a hand-written PR in the consumer.
- **Merge verdict.** Pass the gate's own verdict (`.git/verdict.json` after `make gate`), not `szb check`'s. With `szb`'s file the reasons start `gate verdict is not a valid szejo.verdict of kind gate`. Fetch checks with `gh api repos/<repo>/commits/<sha>/check-runs > checks.json`. With the gate's file and no check runs on the head, it reads `blocked` because the required Cursor Bugbot and Security Reviewer checks from app `cursor` have not reported on HEAD. Those two checks must be present and conclude `success` on that exact SHA; missing, pending, `neutral`, `skipped` or failed is not mergeable. Cursor Approval Agent is not a required check. A sy-only PR shows `adversarial review verdict not yet recorded for HEAD` until a DR DOOM review for that head is given as `--review-json` (an object with `reviewer`, `verdict`, `head`), and `--no-require-review` cannot waive it.
- **Deploy smoke.** Serve a folder with `python3 -m http.server <port> --bind 127.0.0.1`, point a scratch config at `/` (passes, exit 0) and at a missing path (`"status": 404`, exit 1).

## Gotchas

- `kit-bootstrap` is bash, not Python: `python3 scripts/kit-bootstrap` is a syntax error.
- In a repo without `.szejo/kit.json`, `kit-bootstrap` exits 1 with `kit-bootstrap: missing <abs repo root>/.szejo/kit.json`; szejo-build has none itself.
- Every kit script and the merge-class list are sy-only, so a PR touching them shows `WAITS-FOR-SY`.
