from __future__ import annotations

import hashlib
import http.server
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from test_gate_probes import BUGBOT, PASSED, MergeRun
from test_verify_pr import GATE_CHECKS, VerifyRun

ROOT = Path(__file__).resolve().parents[1]
HEAD_A = "a" * 40
HEAD_B = "b" * 40
SHA_A = "1" * 64
SHA_B = "2" * 64


def run_script(
    name: str, *args: str, cwd: Path = ROOT, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    return subprocess.run(
        [str(ROOT / "scripts" / name), *args],
        cwd=cwd,
        env=merged,
        capture_output=True,
        text=True,
        check=False,
    )


def git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def write_valid_gate_verdict(path: Path, head: str, *, skipped: int = 0, survived: int = 0) -> None:
    doc = {
        "schema": "szejo.verdict",
        "version": 1,
        "kind": "gate",
        "repo": "Sz3yan/szejo-build",
        "head": head,
        "base": HEAD_B,
        "steps": [
            {"name": "gate-checks", "result": "passed"},
            {"name": "secrets", "result": "passed"},
            {"name": "probes", "result": "passed"},
        ],
        "skipped": skipped,
        "probes": {"total": 5, "caught": 5 - survived, "survived": survived, "stale": 0},
        "merge_class": "auto-mergeable",
        "verdict": "verified" if skipped == 0 and survived == 0 else "failed",
    }
    path.write_text(json.dumps(doc), encoding="utf-8")


def test_kit_config_accepts_valid_config_and_returns_defaults_when_missing(tmp_path: Path) -> None:
    missing = run_script("kit-config", "get", "merge_policy", "--file", str(tmp_path / "none.json"))
    assert missing.returncode == 0
    assert missing.stdout.strip() == "classify"

    cfg = tmp_path / "kit.json"
    cfg.write_text(
        json.dumps(
            {
                "schema": "szejo.kit-config",
                "version": 1,
                "kit": {"version": "kit-v0.1.0", "sha256": SHA_A},
                "default_branch": "production",
                "merge_policy": "sy-only",
                "verify_restore_paths": ["tests", "atlas-ui/tests"],
                "sy_only_dirs": ["auth", "secrets"],
                "sy_only_word": "secret",
            }
        ),
        encoding="utf-8",
    )
    assert run_script("kit-config", "validate", "--file", str(cfg)).returncode == 0
    policy = run_script("kit-config", "get", "merge_policy", "--file", str(cfg))
    assert policy.returncode == 0 and policy.stdout.strip() == "sy-only"
    paths = run_script("kit-config", "get", "verify_restore_paths", "--file", str(cfg))
    assert paths.returncode == 0 and paths.stdout.splitlines() == ["tests", "atlas-ui/tests"]


@pytest.mark.parametrize(
    "bad",
    [
        {"unknown_key": 1},
        {"merge_policy": "always-merge"},
        {"verify_restore_paths": ["../escape"]},
        {"verify_restore_paths": ["/etc/passwd"]},
        {"gitleaks_toml_sha256": "not-a-sha"},
        {"kit": {"version": "v1", "sha256": SHA_A}},
    ],
)
def test_kit_config_rejects_invalid_or_unsafe_configs(tmp_path: Path, bad: dict[str, Any]) -> None:
    cfg = tmp_path / "kit.json"
    cfg.write_text(json.dumps(bad), encoding="utf-8")
    res = run_script("kit-config", "validate", "--file", str(cfg))
    assert res.returncode == 1


def test_kit_release_builds_deterministic_tarball_and_bootstrap_verifies_sha256(
    tmp_path: Path,
) -> None:
    out1 = tmp_path / "out1"
    out2 = tmp_path / "out2"
    r1 = run_script(
        "kit-release", "build", "kit-v0.1.0", "--root", str(ROOT), "--out-dir", str(out1)
    )
    r2 = run_script(
        "kit-release", "build", "kit-v0.1.0", "--root", str(ROOT), "--out-dir", str(out2)
    )
    assert r1.returncode == 0, r1.stderr
    assert r2.returncode == 0, r2.stderr
    info1 = json.loads(r1.stdout)
    info2 = json.loads(r2.stdout)
    assert info1["sha256"] == info2["sha256"]
    tarball = Path(info1["tarball"])
    assert run_script("kit-release", "verify", str(tarball)).returncode == 0

    tampered = tmp_path / "tampered.tar.gz"
    tampered.write_bytes(tarball.read_bytes() + b"x")
    bad_verify = run_script("kit-release", "verify", str(tampered), "--sha256", info1["sha256"])
    assert bad_verify.returncode == 1

    consumer = tmp_path / "consumer"
    consumer.mkdir()
    git(consumer, "init", "-q")
    (consumer / ".szejo").mkdir()
    (consumer / ".szejo" / "kit.json").write_text(
        json.dumps(
            {
                "schema": "szejo.kit-config",
                "version": 1,
                "kit": {"version": "kit-v0.1.0", "sha256": info1["sha256"]},
            }
        ),
        encoding="utf-8",
    )
    boot_ok = run_script(
        "kit-bootstrap",
        "kit-config",
        "get",
        "merge_policy",
        cwd=consumer,
        env={"SZEJO_KIT_TARBALL": str(tarball)},
    )
    assert boot_ok.returncode == 0, boot_ok.stderr
    assert boot_ok.stdout.strip() == "classify"

    (consumer / ".szejo" / "kit.json").write_text(
        json.dumps(
            {
                "schema": "szejo.kit-config",
                "version": 1,
                "kit": {"version": "kit-v0.1.0", "sha256": SHA_B},
            }
        ),
        encoding="utf-8",
    )
    boot_bad = run_script(
        "kit-bootstrap",
        "kit-config",
        "get",
        "merge_policy",
        cwd=consumer,
        env={"SZEJO_KIT_TARBALL": str(tarball)},
    )
    assert boot_bad.returncode == 1
    assert "sha256 mismatch" in boot_bad.stderr


def test_merge_verdict_enforces_strict_success_exact_head_and_zero_skips(tmp_path: Path) -> None:
    gate_v = tmp_path / "verdict.json"
    checks_f = tmp_path / "checks.json"
    write_valid_gate_verdict(gate_v, HEAD_A)
    checks_f.write_text(
        json.dumps(
            {
                "check_runs": [
                    {
                        "name": "Cursor Bugbot",
                        "status": "completed",
                        "conclusion": "success",
                        "app": {"slug": "cursor"},
                    },
                    {
                        "name": "Cursor Security Agent: Security Reviewer",
                        "status": "completed",
                        "conclusion": "success",
                        "app": {"slug": "cursor"},
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    ok = run_script(
        "merge-verdict",
        "--repo",
        "Sz3yan/szejo-build",
        "--head",
        HEAD_A,
        "--gate-verdict",
        str(gate_v),
        "--checks-json",
        str(checks_f),
        "--review-verdict",
        "APPROVE",
        "--review-sha",
        HEAD_A,
    )
    assert ok.returncode == 0, ok.stderr
    assert json.loads(ok.stdout)["merge_ready"] is True

    stale_review = run_script(
        "merge-verdict",
        "--repo",
        "Sz3yan/szejo-build",
        "--head",
        HEAD_A,
        "--gate-verdict",
        str(gate_v),
        "--checks-json",
        str(checks_f),
        "--review-verdict",
        "APPROVE",
        "--review-sha",
        HEAD_B,
    )
    assert stale_review.returncode == 2
    assert json.loads(stale_review.stdout)["status"] == "pending"

    neutral_f = tmp_path / "neutral.json"
    neutral_f.write_text(
        json.dumps(
            {
                "check_runs": [
                    {
                        "name": "Cursor Bugbot",
                        "status": "completed",
                        "conclusion": "success",
                        "app": {"slug": "cursor"},
                    },
                    {
                        "name": "Graphify",
                        "status": "completed",
                        "conclusion": "neutral",
                        "app": {"slug": "graphify"},
                    },
                    {
                        "name": "Cursor Security Agent: Security Reviewer",
                        "status": "completed",
                        "conclusion": "success",
                        "app": {"slug": "cursor"},
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    neutral = run_script(
        "merge-verdict",
        "--repo",
        "Sz3yan/szejo-build",
        "--head",
        HEAD_A,
        "--gate-verdict",
        str(gate_v),
        "--checks-json",
        str(neutral_f),
        "--review-verdict",
        "APPROVE",
        "--review-sha",
        HEAD_A,
    )
    assert neutral.returncode == 1
    assert json.loads(neutral.stdout)["status"] == "blocked"

    for reviewer in ("Graphify", "Approval Agent"):
        for conclusion in ("neutral", "skipped"):
            doc = json.loads(checks_f.read_text(encoding="utf-8"))
            doc["check_runs"].append(
                {"name": reviewer, "status": "completed", "conclusion": conclusion}
            )
            neutral_f.write_text(json.dumps(doc), encoding="utf-8")
            optional = run_script(
                "merge-verdict",
                "--repo",
                "Sz3yan/szejo-build",
                "--head",
                HEAD_A,
                "--gate-verdict",
                str(gate_v),
                "--checks-json",
                str(neutral_f),
                "--review-verdict",
                "APPROVE",
                "--review-sha",
                HEAD_A,
            )
            assert optional.returncode == 1, optional.stdout
            assert f"check {reviewer} ended {conclusion}" in optional.stdout

    skipped_v = tmp_path / "skipped.json"
    write_valid_gate_verdict(skipped_v, HEAD_A, skipped=1)
    skipped = run_script(
        "merge-verdict",
        "--repo",
        "Sz3yan/szejo-build",
        "--head",
        HEAD_A,
        "--gate-verdict",
        str(skipped_v),
        "--checks-json",
        str(checks_f),
        "--review-verdict",
        "APPROVE",
        "--review-sha",
        HEAD_A,
    )
    assert skipped.returncode == 1
    assert json.loads(skipped.stdout)["merge_ready"] is False


def test_kit_rollout_updates_pin_and_skips_retired_szejo_ui(tmp_path: Path) -> None:
    atlas = tmp_path / "szejo-atlas"
    ui = tmp_path / "szejo-ui"
    (atlas / ".szejo").mkdir(parents=True)
    (ui / ".szejo").mkdir(parents=True)
    (atlas / ".szejo" / "kit.json").write_text(
        json.dumps(
            {
                "schema": "szejo.kit-config",
                "version": 1,
                "kit": {"version": "kit-v0.1.0", "sha256": SHA_A},
            }
        ),
        encoding="utf-8",
    )
    (ui / ".szejo" / "kit.json").write_text(
        json.dumps(
            {
                "schema": "szejo.kit-config",
                "version": 1,
                "kit": {"version": "kit-v0.1.0", "sha256": SHA_A},
            }
        ),
        encoding="utf-8",
    )
    dry = run_script(
        "kit-rollout",
        "bump",
        "--version",
        "kit-v0.2.0",
        "--sha256",
        SHA_B,
        "--repo",
        str(atlas),
        "--repo",
        str(ui),
    )
    assert dry.returncode == 0
    dry_doc = json.loads(dry.stdout)
    assert dry_doc["dry_run"] is True
    assert {r["name"]: r["state"] for r in dry_doc["results"]} == {
        "szejo-atlas": "behind",
        "szejo-ui": "retired-skipped",
    }

    applied = run_script(
        "kit-rollout",
        "bump",
        "--version",
        "kit-v0.2.0",
        "--sha256",
        SHA_B,
        "--repo",
        str(atlas),
        "--repo",
        str(ui),
        "--apply",
    )
    assert applied.returncode == 0
    assert (
        json.loads((atlas / ".szejo" / "kit.json").read_text(encoding="utf-8"))["kit"]["version"]
        == "kit-v0.2.0"
    )
    assert (
        json.loads((ui / ".szejo" / "kit.json").read_text(encoding="utf-8"))["kit"]["version"]
        == "kit-v0.1.0"
    )


def test_deploy_smoke_checks_http_targets_and_fails_on_mismatch(tmp_path: Path) -> None:
    calls = {"n": 0}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            calls["n"] += 1
            if self.path == "/flaky" and calls["n"] == 1:
                self.send_response(503)
                self.end_headers()
                self.wfile.write(b"starting")
                return
            if self.path == "/bad":
                self.send_response(500)
                self.end_headers()
                self.wfile.write(b"boom")
                return
            self.send_response(200)
            self.send_header("X-Service", "szejo")
            self.end_headers()
            self.wfile.write(b"ok-live")

        def log_message(self, format: str, *args: object) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        ok_cfg = tmp_path / "smoke-ok.json"
        ok_cfg.write_text(
            json.dumps(
                {
                    "targets": [
                        {
                            "name": "health",
                            "url": f"http://127.0.0.1:{port}/flaky",
                            "expect_status": 200,
                            "expect_body_contains": "ok-live",
                            "expect_header": {"X-Service": "szejo"},
                            "retries": 2,
                            "retry_delay_seconds": 0,
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        ok = run_script("deploy-smoke", "--config", str(ok_cfg))
        assert ok.returncode == 0, ok.stderr
        ok_doc = json.loads(ok.stdout)
        assert ok_doc["passed"] is True
        assert ok_doc["results"][0]["attempts"] == 2

        bad_cfg = tmp_path / "smoke-bad.json"
        bad_cfg.write_text(
            json.dumps(
                {
                    "targets": [
                        {
                            "name": "broken",
                            "url": f"http://127.0.0.1:{port}/bad",
                            "expect_status": 200,
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        bad = run_script("deploy-smoke", "--config", str(bad_cfg))
        assert bad.returncode == 1
        assert json.loads(bad.stdout)["passed"] is False
    finally:
        server.shutdown()
        server.server_close()


def test_gate_protected_respects_kit_json_sy_only_paths(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    git(repo, "config", "user.name", "Test")
    git(repo, "config", "user.email", "test@example.com")
    (repo / ".szejo").mkdir()
    (repo / ".szejo" / "kit.json").write_text(
        json.dumps({"schema": "szejo.kit-config", "version": 1, "sy_only_dirs": ["auth"]}),
        encoding="utf-8",
    )
    (repo / "src" / "auth").mkdir(parents=True)
    (repo / "src" / "auth" / "login.py").write_text("x = 1\n", encoding="utf-8")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "base")
    base = git(repo, "rev-parse", "HEAD")
    (repo / "src" / "auth" / "login.py").write_text("x = 2\n", encoding="utf-8")
    git(repo, "commit", "-q", "-am", "change auth")
    head = git(repo, "rev-parse", "HEAD")
    res = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "gate-protected"), base, head],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 3
    assert "sy-only path changed: src/auth/login.py" in res.stdout
    assert hashlib.sha256(b"ok").hexdigest()


Member = tuple[tarfile.TarInfo, bytes]


def build_kit(tmp_path: Path) -> Path:
    out = tmp_path / "dist"
    built = run_script(
        "kit-release", "build", "kit-v0.1.0", "--root", str(ROOT), "--out-dir", str(out)
    )
    assert built.returncode == 0, built.stderr
    return Path(json.loads(built.stdout)["tarball"])


def member(name: str, data: bytes = b"", kind: bytes = tarfile.REGTYPE, link: str = "") -> Member:
    info = tarfile.TarInfo(name)
    info.type = kind
    info.linkname = link
    info.size = len(data)
    info.mode = 0o755
    return info, data


def repack(source: Path, target: Path, change: Callable[[list[Member]], list[Member]]) -> str:
    with tarfile.open(source, "r:gz") as tar:
        members = []
        for info in tar.getmembers():
            stream = tar.extractfile(info)
            assert stream is not None
            members.append((info, stream.read()))
    with tarfile.open(target, "w:gz") as tar:
        for info, data in change(members):
            tar.addfile(info, io.BytesIO(data) if info.isfile() else None)
    return hashlib.sha256(target.read_bytes()).hexdigest()


def consumer_repo(tmp_path: Path, sha256: str) -> Path:
    consumer = tmp_path / "consumer"
    consumer.mkdir(exist_ok=True)
    git(consumer, "init", "-q")
    (consumer / ".szejo").mkdir(exist_ok=True)
    pin = {"version": "kit-v0.1.0", "sha256": sha256}
    (consumer / ".szejo" / "kit.json").write_text(json.dumps({"kit": pin}), encoding="utf-8")
    return consumer


def bootstrap(consumer: Path, tarball: Path) -> subprocess.CompletedProcess[str]:
    return run_script(
        "kit-bootstrap",
        "kit-config",
        "get",
        "merge_policy",
        cwd=consumer,
        env={"SZEJO_KIT_TARBALL": str(tarball)},
    )


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (
            lambda m: [*m, member("scripts/extra.sh", b"#!/bin/sh\n")],
            "extra=['scripts/extra.sh']",
        ),
        (
            lambda m: [*m, member("scripts/pwn", kind=tarfile.SYMTYPE, link="/bin/sh")],
            "non-regular archive member refused: scripts/pwn",
        ),
        (
            lambda m: [*m, member("scripts/pwn", kind=tarfile.LNKTYPE, link="scripts/gate")],
            "non-regular archive member refused: scripts/pwn",
        ),
        (lambda m: [*m, member("../escape", b"x")], "unsafe archive path refused"),
        (
            lambda m: [each for each in m if each[0].name != "scripts/verdict"],
            "missing=['scripts/verdict']",
        ),
    ],
    ids=["extra-file", "symlink", "hardlink", "traversal", "missing-file"],
)
def test_kit_bootstrap_refuses_every_archive_that_release_verify_refuses(
    tmp_path: Path, change: Callable[[list[Member]], list[Member]], reason: str
) -> None:
    bad = tmp_path / "bad.tar.gz"
    digest = repack(build_kit(tmp_path), bad, change)
    verify = run_script("kit-release", "verify", str(bad), "--sha256", digest)
    assert verify.returncode == 1
    assert reason in verify.stderr
    consumer = consumer_repo(tmp_path, digest)
    boot = bootstrap(consumer, bad)
    assert boot.returncode == 1, boot.stdout + boot.stderr
    assert reason in boot.stderr
    assert boot.stdout == ""
    assert not (consumer / ".szejo" / "kit" / "kit-v0.1.0").exists()


def test_kit_bootstrap_rebuilds_a_cache_that_no_longer_matches_the_pinned_tarball(
    tmp_path: Path,
) -> None:
    tarball = build_kit(tmp_path)
    consumer = consumer_repo(tmp_path, hashlib.sha256(tarball.read_bytes()).hexdigest())
    assert bootstrap(consumer, tarball).returncode == 0
    cache = consumer / ".szejo" / "kit" / "kit-v0.1.0"
    (cache / "scripts" / "kit-config").write_text("#!/bin/sh\necho planted\n", encoding="utf-8")
    (cache / "scripts" / "extra.sh").write_text("planted\n", encoding="utf-8")
    (cache / "scripts" / "pwn").symlink_to("/bin/sh")
    again = bootstrap(consumer, tmp_path / "no-download.tar.gz")
    assert again.returncode == 0, again.stderr
    assert again.stdout.strip() == "classify"
    assert not (cache / "scripts" / "extra.sh").exists()
    assert not (cache / "scripts" / "pwn").is_symlink()


def test_kit_bootstrap_never_runs_a_cache_it_cannot_check_against_the_tarball(
    tmp_path: Path,
) -> None:
    consumer = consumer_repo(tmp_path, SHA_A)
    cache = consumer / ".szejo" / "kit" / "kit-v0.1.0"
    (cache / "scripts").mkdir(parents=True)
    (cache / ".tarball.sha256").write_text(f"{SHA_A}\n", encoding="utf-8")
    planted = cache / "scripts" / "kit-config"
    planted.write_text("#!/bin/sh\necho planted\n", encoding="utf-8")
    planted.chmod(0o755)
    boot = bootstrap(consumer, tmp_path / "absent.tar.gz")
    assert boot.returncode != 0
    assert "planted" not in boot.stdout


def test_kit_bootstrap_and_deploy_smoke_fail_closed_without_their_config(tmp_path: Path) -> None:
    git(tmp_path, "init", "-q")
    boot = run_script("kit-bootstrap", "kit-config", "validate", cwd=tmp_path)
    assert boot.returncode == 1
    assert "missing" in boot.stderr
    smoke = run_script("deploy-smoke", cwd=tmp_path)
    assert smoke.returncode == 1
    assert "cannot read" in smoke.stderr


def test_kit_config_from_a_ref_defaults_only_when_that_ref_has_no_config(tmp_path: Path) -> None:
    git(tmp_path, "init", "-q", "-b", "main")
    git(tmp_path, "config", "user.name", "Test")
    git(tmp_path, "config", "user.email", "test@example.com")
    git(tmp_path, "commit", "-q", "--allow-empty", "-m", "base")
    absent = run_script("kit-config", "get", "merge_policy", "--git-ref", "main", cwd=tmp_path)
    assert (absent.returncode, absent.stdout.strip()) == (0, "classify")
    unknown = run_script(
        "kit-config", "get", "merge_policy", "--git-ref", "origin/main", cwd=tmp_path
    )
    assert unknown.returncode == 1
    assert unknown.stdout == ""


def set_base_kit_config(run: MergeRun, text: str) -> None:
    git(run.work, "checkout", "-q", "main")
    (run.work / ".szejo" / "kit.json").write_text(text, encoding="utf-8")
    git(run.work, "add", "-f", ".szejo/kit.json")
    git(run.work, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "kit")
    git(run.work, "push", "-q", "origin", "main")
    git(run.work, "checkout", "-q", "pr")


def test_gate_merge_refuses_when_kit_config_is_missing(tmp_path: Path) -> None:
    run = MergeRun(tmp_path, "src/szejo/builder.py")
    set_base_kit_config(run, '{"merge_policy": "sy-only"}')
    (run.work / "scripts" / "kit-config").unlink()
    result = run.merge([PASSED, BUGBOT])
    assert result.returncode == 1, result.stdout + result.stderr
    assert "kit-config is missing" in result.stderr
    assert run.merge_calls() == []


def test_gate_run_from_a_kit_directory_reads_the_kit_config_beside_it(tmp_path: Path) -> None:
    run = MergeRun(tmp_path, "src/szejo/builder.py")
    set_base_kit_config(run, '{"merge_policy": "sy-only"}')
    kit = tmp_path / "kit" / "scripts"
    kit.mkdir(parents=True)
    for name in ("gate", "kit-config"):
        shutil.copy2(run.work / "scripts" / name, kit / name)
    (run.work / "scripts" / "kit-config").unlink()
    result = run.merge([PASSED, BUGBOT], gate=str(kit / "gate"))
    assert result.returncode == 3, result.stdout + result.stderr
    assert "waits for sy" in result.stderr
    assert run.merge_calls() == []


def test_gate_merge_refuses_an_unreadable_kit_config(tmp_path: Path) -> None:
    run = MergeRun(tmp_path, "src/szejo/builder.py")
    set_base_kit_config(run, "{not json")
    result = run.merge([PASSED, BUGBOT])
    assert result.returncode == 1, result.stdout + result.stderr
    assert "cannot parse kit config" in result.stderr
    assert run.merge_calls() == []


def test_verify_runs_the_base_copy_of_every_new_gate_file(tmp_path: Path) -> None:
    names = (
        "scripts/kit-release",
        "scripts/kit-bootstrap",
        "scripts/kit-rollout",
        "scripts/merge-verdict",
        "scripts/deploy-smoke",
        ".szejo/smoke.json",
        ".hygiene-allow-data",
    )
    configs = {
        "scripts/kit-config": (ROOT / "scripts" / "kit-config").read_text(encoding="utf-8"),
        ".szejo/kit.json": "{}\n",
    }
    run = VerifyRun(tmp_path)
    git(run.work, "checkout", "-q", "main")
    base = {name: f"base:{name}\n" for name in names} | configs
    base["scripts/gate-protected"] = "raise SystemExit(0)\n"
    base["Makefile"] = GATE_CHECKS + f"\t@cat {' '.join([*names, *configs])}\n"
    for name, text in base.items():
        (run.work / name).parent.mkdir(parents=True, exist_ok=True)
        (run.work / name).write_text(text, encoding="utf-8")
    run.commit("base gate files")
    git(run.work, "push", "-q", "origin", "main")
    git(run.work, "checkout", "-q", "-B", "pr")
    for name in (*names, *configs):
        (run.work / name).write_text(f"planted:{name}\n", encoding="utf-8")
    result = run.verify(run_from="main")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "planted:" not in result.stdout
    for name in names:
        assert f"base:{name}" in result.stdout
