# kit-v0.2.1 Design & Threat Model

Speed up the shared SZEJO gate without weakening any guard. Hard invariants unchanged: zero skipped tests (skips fail unconditionally), zero skip/bypass env vars, required checks stay `gate`, `Cursor Bugbot`, and `Cursor Security Agent: Security Reviewer`, tooling stays harness-agnostic under `.szejo/` and `AGENTS.md`, and `Sz3yan/szejo-secrets` is untouched.

## 1. The Three Changes

| Change | Deleted | Added | New Trust Boundary |
| --- | --- | --- | --- |
| **1. Parallel probes** (`scripts/probe`) | Shared single-worktree loop and cross-probe `clean` cache in `run_all()`. | Bounded pool (`--workers N`, default `nproc`, max `len(probes)`); per-worker `git worktree`, `0700` `TMPDIR`/`TEMP`/`TMP`/`XDG_CACHE_HOME`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_NOSYSTEM=1`; `start_new_session=True` + `killpg`; `probes.json`-ordered output; fail-closed cancellation. | Worker-to-worker and worker-to-host isolation: no probe may perturb another or turn a crash/kill into `CAUGHT`. |
| **2. Cached, hash-checked kit** (`kit-bootstrap`, `kit-release`, `kit-config`) | Vendored kit scripts in consumers, `kit-sync`, `kit.manifest`, `kit.patch` (`szejo-mainframe` 354-line patch, `szejo` patch), bash/Python double-hash, live `rmtree`. | Upstream `kit.patch` fixes once in `szejo-build` (`hygiene` shebang parser, `.venv/bin/gitleaks` + `|| return 1`, nested `/tests/` in `gate-protected`, additive `required_checks`); declare repo specifics in `.szejo/kit.json` (`verify_allowed_extensions`, `protected_regex`, existing keys). One `python3 -I` `kit-bootstrap` with `<cache>/<sha256>/`. | Untrusted download/cache bytes execute only after in-memory SHA-256 + `kit.manifest` + version checks in an owner-only dir. |
| **3. Fast inner loop vs. full gate** (`probes.json`, `probe`, `verdict`, `merge-verdict`) | `"tests/**"` in `probes.json` `full_on` (keep `*conftest.py`); hardcoded `is_test()` full trigger in `--affected`; `scripts/gate run` calling `--base`. | Inner loop (`scripts/probe --affected <base>` via `.szejo/bin/szejo check --fast` / `make check-fast`) runs affected tests and `watched(probe)` matches. Full gate (`scripts/gate run`) unconditionally runs `scripts/probe --all` and records `probes.scope = "all"`. | Structural split between inner-loop output and merge-gate evidence (`verdict.json`, `.git/local-gate-pass`, `local-gate`). |

## 2. Kit Download & Cache Threat Model (Fail Closed)

- **Tampered cache**: Keyed by `<sha256>` (not tag) under `${XDG_CACHE_HOME:-$HOME/.cache}/szejo-kit` (`0700`, owner-uid only; reject foreign-owned, group/world-writable, or symlinked `SZEJO_KIT_CACHE`). Tarball bytes (including `SZEJO_KIT_TARBALL`, mirror only) are hashed in memory against `kit.sha256`; every file's digest, mode, exact file set, and non-symlink type are verified against `kit.manifest`. Any mismatch exits non-zero.
- **TOCTOU (verify vs. use)**: One `python3 -I` process verifies bytes in memory, extracts to a fresh `0700` temp dir (`O_NOFOLLOW`), sets `0500`/`0400`, and publishes with `os.rename` (never `rmtree`s a live dir; on `EEXIST`, re-verifies owner, `0500` mode, and `kit.manifest` digests). Before `exec`, it opens `scripts/<cmd>` with `O_RDONLY | O_NOFOLLOW`, verifies `fstat` + fd SHA-256, and runs via `os.fexecve` (Linux) or `os.execv` from the read-only dir. `verify_in_clone` reads `.szejo/kit.json` and `kit-bootstrap` from `origin/<default_branch>`, never the PR head.
- **Tag moved**: `.szejo/kit.json` pins `version` and `sha256`; a moved tag fails SHA-256 before touching cache. Bootstrap also requires `kit.manifest` header version `== kit.version`, blocking cross-version replay.
- **Offline**: Warm cache matching `sha256` runs offline; cold/missing cache fails closed non-zero with no fallback.

## 3. Parallel Probe False Passes & Proof Tests

- **Shared `/tmp`**: Sibling tests writing fixed `/tmp` paths could break another worker's mutated run (`exit 1` -> false `CAUGHT`). *Fix*: per-worker `git worktree` + `0700` `TMPDIR`/`TEMP`/`TMP`/`XDG_CACHE_HOME`; tests use `tmp_path`/`$TMPDIR`. *Proof*: concurrent survivor checking clean `TMPDIR` alongside a sibling polluting its own `TMPDIR` and tree -> survivor still reports `SURVIVED`.
- **Env/workspace leakage**: Caller `PYTEST_*`/`GIT_*`/`MAKE*`, `~/.gitconfig` (`commit.gpgsign=true`), or stray `.pyc`/untracked files skew results. *Fix*: scrubbed env (`DROPPED_ENV`, `PYTHONDONTWRITEBYTECODE=1`, `PYTHONSAFEPATH=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_NOSYSTEM=1`), separate subprocess per run, `git checkout -- . && git clean -fdx` between reuses. *Proof*: inject `PYTEST_ADDOPTS=-k nothing`, failing `GIT_CONFIG_GLOBAL`, and sibling stray `conftest.py` -> clean pass holds and survivor stays `SURVIVED`.
- **Killed worker counted as `CAUGHT`**: Only exact `returncode == 1` after a `returncode == 0` clean pre-check counts as `CAUGHT`. Signals (`-9`/`-15`/`137`/`143`), `returncode >= 2`, timeouts, worker exceptions, and cancelled futures classify as `STALE` (reaping process groups via `killpg`); exit `0` requires `caught == total == len(probes)` and `survived == stale == 0`. *Proof*: three tests in `tests/test_probe.py` where the mutated run (a) self-signals `SIGKILL`/`SIGTERM`, (b) times out, (c) raises beside a survivor -> all exit non-zero with `STALE`, never `CAUGHT`.

## 4. Inner Loop Cannot Be Mistaken for Merge Gate

1. **No stamp/status**: Inner loop never writes `.git/local-gate-pass` or posts `local-gate`; `.githooks/pre-push` requires a full-gate stamp for exact `HEAD`, `Makefile`, and `scripts/gate`.
2. **Verdict kind**: `verdict read` and `merge-verdict` accept only `kind == "gate"`; inner loop writes no gate verdict.
3. **Full probe count**: `scripts/gate run` runs `scripts/probe --all` and writes `probes.scope = "all"`. `verdict` checks `probes.total == len(HEAD:probes.json)` (`probes.json` stays `sy-only`); `merge-verdict` rejects `scope != "all"`, `total != expected`, or `skipped != 0`.
4. **No env-var downgrade**: No env var narrows `scripts/gate run`; CI `gate` and DR DOOM's `gate verify` always run the full gate in a clean clone using `origin/<default_branch>`'s kit.

## 5. Migration Order (5 Repos)

1. **`szejo-build`** (kit source, 114 probes): land Changes 1–3 + upstream `kit.patch` fixes, pass `make gate`, sy cuts `kit-v0.2.1` + `.sha256`.
2. **`szejo-atlas`** (canary on `kit-v0.1.0`, 198 probes): bump `.szejo/kit.json`, update `kit-bootstrap`, drop leftover copied scripts and `tests/**` from `full_on`; proves parallel probes on the largest suite.
3. **`szejo-bot`** (`09d7548`, no patch, 64 probes): add `.szejo/kit.json` + `kit-bootstrap`; delete vendored kit scripts, `kit-sync`, `kit.manifest`.
4. **`szejo`** (`29c3a6f`, medium patch, 33 probes): move branch, gitleaks hash, additive `test` check, pins, and restore/protected paths into `.szejo/kit.json`; update `SZEJO_PINS`; delete vendored scripts, `kit-sync`, `kit.manifest`, `kit.patch`.
5. **`szejo-mainframe`** (`f365c68`, 354-line patch, 127 probes — highest sensitivity, last): move `protected_prefixes`, `verify_restore_paths`, `ensure_gitleaks_in_verify`, `protected_regex`, and `verify_allowed_extensions: [".md"]` into `.szejo/kit.json`; delete vendored scripts, `kit-sync`, `kit.manifest`, `kit.patch`.

## 6. Measured Time Saved Per Run

Measured on this 4-vCPU host in `szejo-build` (114 probes, 99 unique commands; static checks `ruff` + `mypy` + `mypy-ratchet` + `hygiene` = `4.3s`):

- **Full gate (Change 1)**: 10 representative clean probe commands took **24.9s sequential** vs **11.7s with 4 workers** (`2.1x`; `~5.0s/probe` clean+mutated -> **~9.5 min** sequential for 114 probes). Amortized across 114 probes on 4 workers (`~3–3.5x`), probes drop from **~9–10 min to ~3 min** (**~6–7 min saved per gate**; proportionally larger on `szejo-atlas` 198 and `szejo-mainframe` 127 probes).
- **Hidden root cause**: `clean_env()` lacked `GIT_CONFIG_GLOBAL=/dev/null`, so hosts with `commit.gpgsign=true` paid SSH-signing RPC per test commit (9 probes ballooned from ~38s to **223.5s**). Isolating `GIT_CONFIG_GLOBAL=/dev/null` eliminates that stall.
- **Inner-loop test edit (Change 3)**: changing one test file (e.g. `tests/test_verdict.py`, 3 probes) drops from **~9–10 min** (114 probes forced by `tests/**`) to **~5–15s** (**>95% saved per iteration**).
