# kit-v0.2.1 Design Note

Make inner-loop iteration fast without changing any trust boundary. Hard invariants unchanged: zero skipped tests (skips fail unconditionally), zero skip/bypass env vars, required checks stay `gate`, `Cursor Bugbot` (`app.id=1210556`), and `Cursor Security Agent: Security Reviewer` (`app.id=1210556`), tooling stays harness-agnostic under `.szejo/` and `AGENTS.md`, `tests/**` and `.szejo/**` stay `sy-only`, and `Sz3yan/szejo-secrets` is untouched.

## Normative Scope (`kit-v0.2.1`)

- **Delivery (no trust-boundary change)**: Ships identically to `kit-v0.2.0` — existing vendored kit, existing `kit-sync`/`kit.patch`, and existing `verify_in_clone` base-restore (with `exit 3` on shadowing files).
- **1. `--affected` inner loop (`probes.json`, `scripts/probe`, `scripts/verdict`, `scripts/merge-verdict`)**:
  - Remove `"tests/**"` from `probes.json` `full_on` (keep `*conftest.py`) and drop the hardcoded `is_test()` full-probe trigger in `--affected` so test-only edits run only affected tests and `watched(probe)` matches.
  - `--affected` prints `SCOPE: affected (inner loop only — NOT merge evidence)`, writes `"scope": "affected"`, never writes `.git/local-gate-pass`, never posts `local-gate`, and never writes a `kind == "gate"` verdict.
  - The full gate with every probe (`scripts/gate run`, running serial `scripts/probe --all`) is the only thing that can write `.git/local-gate-pass`, and pre-push accepts only a stamp written by a full run for that commit. `verdict` and `merge-verdict` require `kind == "gate"`, `probes.scope == "all"`, `probes.total == len(HEAD:probes.json)`, and `skipped == 0`. No env var narrows `scripts/gate run`.
- **2. Probe accounting invariants (`scripts/probe`)**:
  - Anchor (`edit["old"]`) not found exactly once (or `old == new`) counts as `STALE`, never `CAUGHT`.
  - Serial early-stop (`scripts/probe:943-944`) stays; probes that never ran after early-stop or cancellation count as `STALE` so `total == caught + survived + stale == len(probes)` always holds, and `exit 0` requires `caught == len(probes)` and `survived == stale == 0`.
  - Keep `GIT_CONFIG_GLOBAL=/dev/null` and `GIT_CONFIG_NOSYSTEM=1` in `clean_env()`. `/tmp/szejo-heavy.lock` remains an external caller lock unreferenced by `scripts/gate` or `scripts/probe`.
- **3. Carry-overs (`scripts/gate`, `scripts/merge-verdict`, `scripts/kit-config`)**:
  - Pin `GH_HOST=github.com`; match Bugbot and Security Reviewer on both `app.slug == "cursor"` and `app.id == 1210556`; fetch check-runs with `--paginate` and assert `len(collected) == total_count`.
  - Reject empty `sy_only_words` entries (non-empty `[a-z0-9_-]+` only) while compiling as `re.compile("|".join(re.escape(w) for w in sy_only_words), re.IGNORECASE)` with unit tests for Unicode folds `ſecret` and `oİdc`.
- **Timing (measured on 4-vCPU host in `szejo-build`, 129 probes, static checks `4.3s`)**: inner-loop `--affected` on a `tests/test_bootstrap.py` edit ran **8 matching probes in 18.0s** (vs. all 129 probes previously forced by `tests/**`), and `GIT_CONFIG_GLOBAL=/dev/null` removes global `commit.gpgsign=true` stalls (9 probes dropped from 223.5s to ~38s). Full gate duration stays unchanged. Nothing from line 23 onward is part of `kit-v0.2.1`.

---

## Deferred: v0.3 Shared Kit

Pinned tarball delivery (`kit.json`, cache, materializer, 5-repo migration, rollback) moves to a separate `v0.3` design.

- **Already closed decisions to carry into v0.3**:
  - Additive-only `.szejo/kit.json` (data-only JSON under `python3 -I`, zero "off" knobs; delete `ensure_gitleaks_in_verify`, `bootstrap_passes_venv`, `kit.repo`, `SZEJO_KIT_TARBALL`, `SZEJO_KIT_CACHE`); upstream `szejo-mainframe`'s 354-line `kit.patch` (`restore_checks` via `nul_match_i`, `requirements.lock`, unconditional gitleaks, `gate gitleaks`, keeping duplicate `conclusion != "success"` check in `required_review_state`, `.hygiene-allow-data` `sy-only`, nested `/tests/`, `shebang_interpreter`).
  - Tarball-only cache `<cache>/<sha256>.tar.gz` (`0700` owner-only, temp-file download + hash + atomic `os.replace`); refuse absolute paths, `..`, hardlinks, symlinks, non-regular and duplicate members; verify `kit.manifest` header version, exact file set, and per-file SHA-256; extract per run into a private `0700` dir and re-hash every file and mode on disk (`3.3 ms` median).
  - CI `pull_request` fails closed on empty `GITHUB_BASE_REF`, runs `git fetch origin "+refs/heads/${GITHUB_BASE_REF}:refs/remotes/origin/${GITHUB_BASE_REF}" || exit 1`, and fails closed on events other than `pull_request` and `push` to `<default_branch>`.
  - Rollout order `szejo-build` -> `szejo-atlas` -> `szejo-bot` -> `szejo` -> `szejo-mainframe`; rollback for patched repos (`szejo-mainframe`, `szejo`) is `git revert` of the migration PR only (pin rollback to `kit-v0.2.0` `sha256:e060a92c8dacb33eab89161cf06c9c49c007b33ec416b0463c7970900a8bb074` allowed only for unpatched repos).
- **DR DOOM open points to resolve in v0.3**:
  1. Pre-land a trusted entry point on `<default_branch>` via its own `sy`-merged PR before any consumer migration.
  2. Build the disposable verification tree strictly from git objects with no symlink following.
  3. Run base `gate-protected` first and fail/flag (`exit 3`) on shadowing files instead of silently deleting them.
  4. Enforce an explicit env allowlist stripping `BASH_ENV`, `ENV`, `MAKEFLAGS`, `MAKEFILES`, `GNUMAKEFLAGS`, `PYTHONPATH`, `PYTHONSTARTUP`, and `GIT_*`.
  5. Specify exact base-ref resolution on local gate and pre-push.
  6. Preserve git history inside the disposable verification tree (for gitleaks history scans and `merge-base`).
  7. Specify `szejo-atlas`'s migration path when dropping `bootstrap_passes_venv`.

## Deferred: Parallel Probes

Parallel probe execution is deferred to a separate future design once `v0.2.1` and `v0.3` ship with a clean measured baseline.
