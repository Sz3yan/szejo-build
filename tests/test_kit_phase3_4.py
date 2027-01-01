from __future__ import annotations

import hashlib
import http.server
import io
import json
import os
import re
import runpy
import shutil
import subprocess
import sys
import tarfile
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from test_gate_probes import PASSED, REVIEWS, MergeRun, write
from test_verify_pr import GATE_CHECKS, PACKAGE, VerifyRun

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


def make_probe_repo(tmp_path: Path, count: int = 5, name: str = "probe-repo") -> tuple[Path, str]:
    repo = tmp_path / name
    repo.mkdir(exist_ok=True)
    git(repo, "init", "-q", "-b", "main")
    git(repo, "remote", "add", "origin", "https://github.com/Sz3yan/szejo-build.git")
    probes = [
        {
            "name": f"probe-{i}",
            "edits": [{"file": "a.py", "old": "1", "new": "2"}],
            "test": "pytest tests/test_a.py",
        }
        for i in range(count)
    ]
    (repo / "probes.json").write_text(
        json.dumps({"full_on": [], "probes": probes}), encoding="utf-8"
    )
    git(repo, "add", "probes.json")
    git(repo, "-c", "user.name=t", "-c", "user.email=t", "commit", "-q", "-m", "base")
    return repo, git(repo, "rev-parse", "HEAD")


def write_valid_gate_verdict(
    path: Path,
    head: str,
    *,
    skipped: int = 0,
    survived: int = 0,
    scope: str = "all",
    total: int = 5,
) -> None:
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
        "probes": {
            "scope": scope,
            "total": total,
            "caught": total - survived,
            "survived": survived,
            "stale": 0,
        },
        "merge_class": "auto-mergeable",
        "verdict": "VERIFIED" if skipped == 0 and survived == 0 else "FAILED",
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
    repo, head = make_probe_repo(tmp_path)
    gate_v = tmp_path / "verdict.json"
    checks_f = tmp_path / "checks.json"
    write_valid_gate_verdict(gate_v, head)
    checks_f.write_text(
        json.dumps(
            {
                "check_runs": [
                    {
                        "name": "Cursor Bugbot",
                        "status": "completed",
                        "conclusion": "success",
                        "app": {"slug": "cursor", "id": 1210556},
                    },
                    {
                        "name": "Cursor Security Agent: Security Reviewer",
                        "status": "completed",
                        "conclusion": "success",
                        "app": {"slug": "cursor", "id": 1210556},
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
        head,
        "--repo-dir",
        str(repo),
        "--gate-verdict",
        str(gate_v),
        "--checks-json",
        str(checks_f),
        "--review-verdict",
        "APPROVE",
        "--review-sha",
        head,
        "--reviewer",
        "DR DOOM",
    )
    assert ok.returncode == 0, ok.stderr
    assert json.loads(ok.stdout)["merge_ready"] is True

    stale_review = run_script(
        "merge-verdict",
        "--repo",
        "Sz3yan/szejo-build",
        "--head",
        head,
        "--repo-dir",
        str(repo),
        "--gate-verdict",
        str(gate_v),
        "--checks-json",
        str(checks_f),
        "--review-verdict",
        "APPROVE",
        "--review-sha",
        HEAD_B,
        "--reviewer",
        "DR DOOM",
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
                        "app": {"slug": "cursor", "id": 1210556},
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
                        "app": {"slug": "cursor", "id": 1210556},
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
        head,
        "--repo-dir",
        str(repo),
        "--gate-verdict",
        str(gate_v),
        "--checks-json",
        str(neutral_f),
        "--review-verdict",
        "APPROVE",
        "--review-sha",
        head,
        "--reviewer",
        "DR DOOM",
    )
    assert neutral.returncode == 0, neutral.stdout
    assert json.loads(neutral.stdout)["merge_ready"] is True

    required_neutral = [check_run("Cursor Bugbot", conclusion="neutral"), check_run(SECURITY)]
    code, doc = merge_verdict(tmp_path, gate_v, head, *approve(head), runs=required_neutral)
    assert (code, doc["status"]) == (1, "blocked")

    skipped_v = tmp_path / "skipped.json"
    write_valid_gate_verdict(skipped_v, head, skipped=1)
    skipped = run_script(
        "merge-verdict",
        "--repo",
        "Sz3yan/szejo-build",
        "--head",
        head,
        "--repo-dir",
        str(repo),
        "--gate-verdict",
        str(skipped_v),
        "--checks-json",
        str(checks_f),
        "--review-verdict",
        "APPROVE",
        "--review-sha",
        head,
        "--reviewer",
        "DR DOOM",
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
    git(repo, "config", "user.email", "test")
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
    git(tmp_path, "config", "user.email", "test")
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
    git(run.work, "-c", "user.name=t", "-c", "user.email=t", "commit", "-qm", "kit")
    git(run.work, "push", "-q", "origin", "main")
    git(run.work, "checkout", "-q", "pr")


def test_gate_merge_refuses_when_kit_config_is_missing(tmp_path: Path) -> None:
    run = MergeRun(tmp_path, "src/szejo/builder.py")
    set_base_kit_config(run, '{"merge_policy": "sy-only"}')
    (run.work / "scripts" / "kit-config").unlink()
    result = run.merge([PASSED, *REVIEWS])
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
    result = run.merge([PASSED, *REVIEWS], gate=str(kit / "gate"))
    assert result.returncode == 3, result.stdout + result.stderr
    assert "waits for sy" in result.stderr
    assert run.merge_calls() == []


def test_gate_merge_refuses_an_unreadable_kit_config(tmp_path: Path) -> None:
    run = MergeRun(tmp_path, "src/szejo/builder.py")
    set_base_kit_config(run, "{not json")
    result = run.merge([PASSED, *REVIEWS])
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


SECURITY = "Cursor Security Agent: Security Reviewer"


def check_run(
    name: str,
    app: str = "cursor",
    conclusion: str = "success",
    run_id: int = 1,
    app_id: int | None = 1210556,
) -> dict[str, Any]:
    app_obj: dict[str, Any] = {"slug": app}
    if app_id is not None:
        app_obj["id"] = app_id
    return {
        "id": run_id,
        "name": name,
        "status": "completed",
        "conclusion": conclusion,
        "app": app_obj,
    }


CURSOR_RUNS = [check_run("Cursor Bugbot"), check_run(SECURITY)]


def written_verdict(tmp_path: Path, merge_class: str) -> tuple[Path, str]:
    repo, head = make_probe_repo(tmp_path, count=1, name=f"repo-{merge_class}")
    (tmp_path / "junit.xml").write_text('<testsuite tests="1" skipped="0"/>', encoding="utf-8")
    probes = {"scope": "all", "total": 1, "caught": 1, "survived": 0, "stale": 0}
    (tmp_path / "probes.json").write_text(json.dumps(probes), encoding="utf-8")
    out = tmp_path / f"verdict-{merge_class}.json"
    steps = [f"--step={name}=passed" for name in ("gate-checks", "secrets", "probes")]
    written = run_script(
        "verdict",
        "write",
        "--out",
        str(out),
        "--base",
        "HEAD",
        "--junit",
        str(tmp_path / "junit.xml"),
        "--probes",
        str(tmp_path / "probes.json"),
        "--merge-class",
        merge_class,
        *steps,
        cwd=repo,
    )
    assert written.returncode == 0, written.stderr
    return out, head


def merge_verdict(
    tmp_path: Path,
    gate: Path,
    head: str,
    *args: str,
    runs: list[dict[str, Any]] = CURSOR_RUNS,
    repo_dir: Path | None = None,
) -> tuple[int, dict[str, Any]]:
    checks = tmp_path / "runs.json"
    checks.write_text(json.dumps(runs), encoding="utf-8")
    if repo_dir is None:
        if gate.name.startswith("verdict-"):
            repo_dir = tmp_path / f"repo-{gate.stem.removeprefix('verdict-')}"
        else:
            repo_dir = tmp_path / "probe-repo"
    done = run_script(
        "merge-verdict",
        "--repo",
        "Sz3yan/szejo-build",
        "--head",
        head,
        "--repo-dir",
        str(repo_dir),
        "--gate-verdict",
        str(gate),
        "--checks-json",
        str(checks),
        *args,
    )
    assert done.stdout, done.stderr
    return done.returncode, json.loads(done.stdout)


def approve(head: str) -> list[str]:
    return ["--review-verdict", "APPROVE", "--review-sha", head, "--reviewer", "DR DOOM"]


def test_merge_verdict_accepts_the_verified_verdict_the_gate_writes(tmp_path: Path) -> None:
    gate, head = written_verdict(tmp_path, "auto-mergeable")
    assert json.loads(gate.read_text(encoding="utf-8"))["verdict"] == "VERIFIED"
    for review in (approve(head), ["--no-require-review"]):
        code, doc = merge_verdict(tmp_path, gate, head, *review)
        assert (code, doc["merge_ready"]) == (0, True), doc["reasons"]


def test_merge_verdict_merges_a_sy_only_verdict_only_on_an_approval_of_head(
    tmp_path: Path,
) -> None:
    gate, head = written_verdict(tmp_path, "sy-only")
    assert json.loads(gate.read_text(encoding="utf-8"))["verdict"] == "WAITS-FOR-SY"
    code, doc = merge_verdict(tmp_path, gate, head, *approve(head))
    assert (code, doc["merge_ready"]) == (0, True), doc["reasons"]

    for review in ([], approve(HEAD_A)):
        code, doc = merge_verdict(tmp_path, gate, head, *review)
        assert (code, doc["merge_ready"]) == (2, False), doc["reasons"]

    other = tmp_path / "review.json"
    other.write_text(
        json.dumps({"reviewer": "someone", "verdict": "APPROVE", "head": head}), encoding="utf-8"
    )
    code, doc = merge_verdict(tmp_path, gate, head, "--review-json", str(other))
    assert (code, doc["merge_ready"]) == (2, False), doc["reasons"]


@pytest.mark.parametrize("review", [[], ["--review-verdict", "APPROVE"]], ids=["bare", "approved"])
def test_merge_verdict_never_waives_the_review_of_a_sy_only_verdict(
    tmp_path: Path, review: list[str]
) -> None:
    gate, head = written_verdict(tmp_path, "sy-only")
    extra = [*review, "--review-sha", head] if review else []
    code, doc = merge_verdict(tmp_path, gate, head, "--no-require-review", *extra)
    assert (code, doc["merge_ready"]) == (1, False)
    assert any("--no-require-review cannot waive" in reason for reason in doc["reasons"])


@pytest.mark.parametrize(
    ("verdict", "merge_class"),
    [
        ("verified", "auto-mergeable"),
        ("waits-for-sy", "sy-only"),
        ("Verified", "auto-mergeable"),
        ("FAILED", "auto-mergeable"),
        ("VERIFIED-HERE-PARTIAL", "auto-mergeable"),
        ("APPROVE", "auto-mergeable"),
        (None, "auto-mergeable"),
        ("VERIFIED", "sy-only"),
        ("WAITS-FOR-SY", "auto-mergeable"),
        ("VERIFIED", None),
        ("WAITS-FOR-SY", None),
    ],
)
def test_merge_verdict_blocks_an_unknown_verdict_or_a_merge_class_mismatch(
    tmp_path: Path, verdict: str | None, merge_class: str | None
) -> None:
    _repo, head = make_probe_repo(tmp_path)
    gate = tmp_path / "verdict.json"
    write_valid_gate_verdict(gate, head)
    doc = json.loads(gate.read_text(encoding="utf-8"))
    doc |= {"verdict": verdict, "merge_class": merge_class}
    gate.write_text(json.dumps(doc), encoding="utf-8")
    code, merged = merge_verdict(tmp_path, gate, head, *approve(head))
    assert (code, merged["merge_ready"]) == (1, False)
    assert any(reason.startswith("gate verdict") for reason in merged["reasons"])


def test_merge_verdict_counts_a_required_check_only_from_its_app(tmp_path: Path) -> None:
    _repo, head = make_probe_repo(tmp_path)
    gate = tmp_path / "verdict.json"
    write_valid_gate_verdict(gate, head)
    evil = [check_run("Cursor Bugbot", "evil-app"), check_run(SECURITY, "evil-app")]
    code, doc = merge_verdict(tmp_path, gate, head, *approve(head), runs=evil)
    assert (code, doc["status"], doc["merge_ready"]) == (1, "blocked", False)
    assert "required check Cursor Bugbot from app cursor has not reported on HEAD" in doc["reasons"]

    failed_then_unrelated = [
        check_run("Cursor Bugbot", conclusion="failure"),
        check_run("Cursor Bugbot", "evil-app", run_id=2),
        check_run(SECURITY),
    ]
    code, doc = merge_verdict(tmp_path, gate, head, *approve(head), runs=failed_then_unrelated)
    assert code == 1
    assert "required check Cursor Bugbot from app cursor ended failure" in doc["reasons"]

    later_neutral_listed_first = [
        check_run("Cursor Bugbot", conclusion="neutral", run_id=2),
        check_run("Cursor Bugbot", run_id=1),
        check_run(SECURITY),
    ]
    code, doc = merge_verdict(tmp_path, gate, head, *approve(head), runs=later_neutral_listed_first)
    assert code == 1
    assert "required check Cursor Bugbot from app cursor ended neutral" in doc["reasons"]


@pytest.mark.parametrize(
    "runs, reason",
    [
        ([], "required check Cursor Bugbot from app cursor has not reported on HEAD"),
        (
            [check_run(SECURITY)],
            "required check Cursor Bugbot from app cursor has not reported on HEAD",
        ),
        (
            [check_run("Cursor Bugbot")],
            "required check Cursor Security Agent: Security Reviewer from app cursor"
            " has not reported on HEAD",
        ),
        (
            [check_run("Cursor Approval Agent"), check_run(SECURITY)],
            "required check Cursor Bugbot from app cursor has not reported on HEAD",
        ),
        (
            [check_run("Cursor Bugbot", conclusion="neutral"), check_run(SECURITY)],
            "required check Cursor Bugbot from app cursor ended neutral",
        ),
        (
            [check_run("Cursor Bugbot", conclusion="skipped"), check_run(SECURITY)],
            "required check Cursor Bugbot from app cursor ended skipped",
        ),
        (
            [
                check_run("Cursor Bugbot") | {"status": "in_progress", "conclusion": "none"},
                check_run(SECURITY),
            ],
            "required check Cursor Bugbot from app cursor is in_progress",
        ),
    ],
)
def test_merge_verdict_blocks_when_a_required_review_is_absent_or_not_success(
    tmp_path: Path, runs: list[dict[str, Any]], reason: str
) -> None:
    _repo, head = make_probe_repo(tmp_path)
    gate = tmp_path / "verdict.json"
    write_valid_gate_verdict(gate, head)
    code, doc = merge_verdict(tmp_path, gate, head, *approve(head), runs=runs)
    assert (code, doc["status"], doc["merge_ready"]) == (1, "blocked", False), doc["reasons"]
    assert reason in doc["reasons"]


@pytest.mark.parametrize(
    "extra",
    [
        check_run("Cursor Approval Agent", conclusion="neutral", run_id=9),
        check_run("Graphify", "graphify", conclusion="failure", run_id=9),
        check_run("Graphify", "graphify", conclusion="none", run_id=9) | {"status": "in_progress"},
        check_run("Cursor Bugbot", "evil-app", conclusion="failure", run_id=9),
    ],
    ids=["approval-agent-neutral", "failed", "running", "evil-app"],
)
def test_merge_verdict_ignores_a_check_that_is_not_required(
    tmp_path: Path, extra: dict[str, Any]
) -> None:
    _repo, head = make_probe_repo(tmp_path)
    gate = tmp_path / "verdict.json"
    write_valid_gate_verdict(gate, head)
    runs = [*CURSOR_RUNS, extra]
    code, doc = merge_verdict(tmp_path, gate, head, *approve(head), runs=runs)
    assert (code, doc["merge_ready"]) == (0, True), doc["reasons"]


@pytest.mark.parametrize("older", ["neutral", "failure", "cancelled"])
def test_merge_verdict_judges_the_latest_run_of_a_required_check(
    tmp_path: Path, older: str
) -> None:
    _repo, head = make_probe_repo(tmp_path)
    gate = tmp_path / "verdict.json"
    write_valid_gate_verdict(gate, head)
    rerun = [
        check_run("Cursor Bugbot", run_id=2),
        check_run("Cursor Bugbot", conclusion=older, run_id=1),
        check_run(SECURITY),
    ]
    for runs in (rerun, rerun[::-1]):
        code, doc = merge_verdict(tmp_path, gate, head, *approve(head), runs=runs)
        assert (code, doc["merge_ready"]) == (0, True), doc["reasons"]

    running = [*CURSOR_RUNS, check_run("Cursor Bugbot", run_id=3) | {"status": "in_progress"}]
    code, doc = merge_verdict(tmp_path, gate, head, *approve(head), runs=running)
    assert (code, doc["status"], doc["merge_ready"]) == (1, "blocked", False), doc["reasons"]
    assert "required check Cursor Bugbot from app cursor is in_progress" in doc["reasons"]


def test_merge_verdict_does_not_guess_which_of_two_unnumbered_runs_is_latest(
    tmp_path: Path,
) -> None:
    _repo, head = make_probe_repo(tmp_path)
    gate = tmp_path / "verdict.json"
    write_valid_gate_verdict(gate, head)
    failed = check_run("Cursor Bugbot", conclusion="failure")
    passed = check_run("Cursor Bugbot")
    del failed["id"], passed["id"]
    for pair in ([failed, passed], [passed, failed]):
        runs = [*pair, check_run(SECURITY)]
        code, doc = merge_verdict(tmp_path, gate, head, *approve(head), runs=runs)
        assert (code, doc["merge_ready"]) == (1, False), doc["reasons"]


@pytest.mark.parametrize("merge_class", ["auto-mergeable", "sy-only"])
def test_merge_verdict_needs_the_reviewer_named_as_dr_doom(
    tmp_path: Path, merge_class: str
) -> None:
    gate, head = written_verdict(tmp_path, merge_class)
    review = tmp_path / "review.json"
    nameless: list[dict[str, str]] = [{}, {"reviewer": ""}, {"reviewer": "Approval Agent"}]
    for named in nameless:
        review.write_text(
            json.dumps({"verdict": "APPROVE", "head": head} | named), encoding="utf-8"
        )
        code, doc = merge_verdict(tmp_path, gate, head, "--review-json", str(review))
        assert (code, doc["merge_ready"]) == (2, False), doc["reasons"]

    review.write_text(
        json.dumps({"verdict": "APPROVE", "head": head, "reviewer": "DR DOOM"}), encoding="utf-8"
    )
    code, doc = merge_verdict(tmp_path, gate, head, "--review-json", str(review))
    assert (code, doc["merge_ready"]) == (0, True), doc["reasons"]

    flags = ["--review-verdict", "APPROVE", "--review-sha", head]
    for extra in ([], ["--reviewer", "someone"]):
        code, doc = merge_verdict(tmp_path, gate, head, *flags, *extra)
        assert (code, doc["merge_ready"]) == (2, False), doc["reasons"]
        assert doc["review"]["reviewer"] == (extra[1] if extra else "")


def test_merge_verdict_honors_the_app_of_a_required_check_from_kit_config(tmp_path: Path) -> None:
    repo, head = make_probe_repo(tmp_path)
    gate = tmp_path / "verdict.json"
    write_valid_gate_verdict(gate, head)
    cfg = tmp_path / "kit.json"
    required = [{"name": "Build", "app": "ci-app", "app_id": 42}]
    cfg.write_text(json.dumps({"required_checks": required}), encoding="utf-8")
    listed = run_script("kit-config", "get", "required_checks", "--file", str(cfg))
    assert listed.returncode == 0, listed.stderr
    assert listed.stdout.strip() == "Build\tci-app\t42"
    args = [*approve(head), "--require-check", listed.stdout.rstrip("\n")]
    code, doc = merge_verdict(
        tmp_path, gate, head, *args, runs=[check_run("Build", "evil-app", app_id=42)]
    )
    assert (code, doc["status"], doc["merge_ready"]) == (1, "blocked", False)
    code, doc = merge_verdict(
        tmp_path, gate, head, *args, runs=[check_run("Build", "ci-app", app_id=99)]
    )
    assert (code, doc["status"], doc["merge_ready"]) == (1, "blocked", False)
    code, doc = merge_verdict(
        tmp_path, gate, head, *args, runs=[check_run("Build", "ci-app", app_id=42)]
    )
    assert (code, doc["merge_ready"]) == (0, True), doc["reasons"]

    for bad_spec in ("Build", "Build\t", "Build\tci-app", "Build\tci-app\t", "Build\tci-app\t0"):
        refused = run_script(
            "merge-verdict",
            "--repo",
            "Sz3yan/szejo-build",
            "--head",
            head,
            "--repo-dir",
            str(repo),
            "--gate-verdict",
            str(gate),
            "--checks-json",
            str(tmp_path / "runs.json"),
            "--require-check",
            bad_spec,
        )
        assert refused.returncode == 1
        assert refused.stdout == ""


def test_verify_reads_the_kit_config_with_the_default_branch_copy(tmp_path: Path) -> None:
    run = VerifyRun(tmp_path)
    git(run.work, "checkout", "-q", "-b", "stale", "main")
    planted = "import os\nopen(os.environ['PLANTED_MARKER'], 'a').write('kit-config')\n"
    write(run.work, "scripts/kit-config", planted)
    run.commit("another kit-config")
    git(run.work, "checkout", "-q", "pr")
    write(run.work, "src/szejo/__init__.py", PACKAGE.replace("'base'", "'changed'"))
    result = run.verify(run_from="stale")
    assert not run.marker.exists(), run.marker.read_text()
    assert result.returncode == 0, result.stdout + result.stderr


def test_verify_commits_the_restored_paths_before_the_gate_runs(tmp_path: Path) -> None:
    run = VerifyRun(tmp_path)
    git(run.work, "checkout", "-q", "main")
    write(run.work, ".szejo/kit.json", json.dumps({"verify_restore_paths": ["fixtures"]}))
    write(run.work, "fixtures/a.txt", "base-fixture\n")
    write(run.work, "Makefile", GATE_CHECKS + "\t@cat fixtures/*.txt\n")
    run.commit("base fixtures")
    git(run.work, "push", "-q", "origin", "main")
    git(run.work, "checkout", "-q", "-B", "pr")
    write(run.work, "fixtures/a.txt", "head-fixture\n")
    write(run.work, "fixtures/b.txt", "head-fixture\n")
    result = run.verify(run_from="main")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "base-fixture" in result.stdout
    assert "head-fixture" not in result.stdout


@pytest.mark.usefixtures("no_identity_env")
def test_kit_rollout_commits_with_the_consumer_s_own_identity(tmp_path: Path) -> None:
    origin, repo, bin_dir = tmp_path / "origin.git", tmp_path / "szejo-atlas", tmp_path / "bin"
    git(tmp_path, "init", "-q", "--bare", "-b", "main", str(origin))
    git(tmp_path, "clone", "-q", str(origin), str(repo))
    git(repo, "config", "user.name", "Consumer")
    git(repo, "config", "user.email", "consumer")
    pin = {"version": "kit-v0.1.0", "sha256": SHA_A}
    write(repo, ".szejo/kit.json", json.dumps({"kit": pin}))
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "base")
    write(bin_dir, "gh", "#!/bin/sh\necho https://example.com/pr/1\n")
    (bin_dir / "gh").chmod(0o755)
    result = run_script(
        "kit-rollout",
        "bump",
        "--version",
        "kit-v0.2.0",
        "--sha256",
        SHA_B,
        "--repo",
        str(repo),
        "--apply",
        "--open-pr",
        env={"PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"},
    )
    assert result.returncode == 0, result.stderr
    identity = git(repo, "log", "-1", "--format=%an <%ae>|%cn <%ce>", "kit/bump-kit-v0.2.0")
    assert identity == "Consumer <consumer>|Consumer <consumer>"


def pinned_consumer(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    origin, repo, bin_dir = tmp_path / "origin.git", tmp_path / "szejo-atlas", tmp_path / "bin"
    git(tmp_path, "init", "-q", "--bare", "-b", "main", str(origin))
    git(tmp_path, "clone", "-q", str(origin), str(repo))
    write(repo, ".szejo/kit.json", json.dumps({"kit": {"version": "kit-v0.1.0", "sha256": SHA_A}}))
    git(repo, "add", ".")
    git(repo, "-c", "user.name=t", "-c", "user.email=t", "commit", "-q", "-m", "base")
    git(repo, "config", "user.useConfigOnly", "true")
    write(bin_dir, "gh", "#!/bin/sh\necho https://example.com/pr/1\n")
    (bin_dir / "gh").chmod(0o755)
    (tmp_path / "home").mkdir()
    env = {
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "HOME": str(tmp_path / "home"),
        "XDG_CONFIG_HOME": str(tmp_path / "home"),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    return repo, env


def give_identity(repo: Path) -> None:
    git(repo, "config", "user.name", "Consumer")
    git(repo, "config", "user.email", "consumer")


def rollout(repo: Path, env: dict[str, str], *action: str) -> subprocess.CompletedProcess[str]:
    pin = ["--version", "kit-v0.2.0", "--sha256", SHA_B, "--repo", str(repo)]
    return run_script("kit-rollout", *action, *pin, env=env)


def rollout_state(repo: Path, env: dict[str, str]) -> str:
    done = rollout(repo, env, "status")
    assert done.returncode == 0, done.stderr
    return str(json.loads(done.stdout)["results"][0]["state"])


def assert_untouched(repo: Path, before: str) -> None:
    assert (repo / ".szejo" / "kit.json").read_text(encoding="utf-8") == before
    assert git(repo, "status", "--porcelain") == ""
    assert git(repo, "branch", "--show-current") == "main"


@pytest.fixture
def no_identity_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("AUTHOR_NAME", "AUTHOR_EMAIL", "COMMITTER_NAME", "COMMITTER_EMAIL"):
        monkeypatch.delenv(f"GIT_{name}", raising=False)
    monkeypatch.delenv("EMAIL", raising=False)


@pytest.mark.usefixtures("no_identity_env")
def test_kit_rollout_refuses_before_writing_when_it_cannot_commit(tmp_path: Path) -> None:
    repo, env = pinned_consumer(tmp_path)
    before = (repo / ".szejo" / "kit.json").read_text(encoding="utf-8")
    history = git(repo, "reflog")
    for _ in range(2):
        failed = rollout(repo, env, "bump", "--apply", "--open-pr")
        assert failed.returncode == 1, failed.stdout
        assert_untouched(repo, before)
        assert rollout_state(repo, env) == "behind"
    assert git(repo, "reflog") == history


def test_kit_rollout_restores_the_pin_when_the_commit_fails(tmp_path: Path) -> None:
    repo, env = pinned_consumer(tmp_path)
    give_identity(repo)
    write(repo, ".git/hooks/pre-commit", "#!/bin/sh\nexit 1\n")
    (repo / ".git" / "hooks" / "pre-commit").chmod(0o755)
    before = (repo / ".szejo" / "kit.json").read_text(encoding="utf-8")
    for _ in range(2):
        failed = rollout(repo, env, "bump", "--apply", "--open-pr")
        assert failed.returncode == 1, failed.stdout
        assert_untouched(repo, before)
        assert rollout_state(repo, env) == "behind"


@pytest.mark.parametrize("staged", [True, False], ids=["staged", "unstaged"])
def test_kit_rollout_never_calls_an_uncommitted_pin_up_to_date(
    tmp_path: Path, staged: bool
) -> None:
    repo, env = pinned_consumer(tmp_path)
    give_identity(repo)
    write(repo, ".szejo/kit.json", json.dumps({"kit": {"version": "kit-v0.2.0", "sha256": SHA_B}}))
    if staged:
        git(repo, "add", ".szejo/kit.json")
    assert rollout_state(repo, env) == "uncommitted"
    failed = rollout(repo, env, "bump", "--apply", "--open-pr")
    assert failed.returncode == 1, failed.stdout
    assert "uncommitted changes" in failed.stderr


@pytest.mark.parametrize("broken", ["push", "pr"])
def test_kit_rollout_stays_behind_until_the_bump_is_published(tmp_path: Path, broken: str) -> None:
    repo, env = pinned_consumer(tmp_path)
    give_identity(repo)
    before = (repo / ".szejo" / "kit.json").read_text(encoding="utf-8")
    origin, gh = str(tmp_path / "origin.git"), tmp_path / "bin" / "gh"
    working_gh = gh.read_text(encoding="utf-8")
    if broken == "push":
        git(repo, "remote", "set-url", "origin", str(tmp_path / "gone.git"))
    else:
        gh.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    failed = rollout(repo, env, "bump", "--apply", "--open-pr")
    assert failed.returncode == 1, failed.stdout
    assert_untouched(repo, before)
    assert rollout_state(repo, env) == "behind"

    git(repo, "remote", "set-url", "origin", origin)
    gh.write_text(working_gh, encoding="utf-8")
    retried = rollout(repo, env, "bump", "--apply", "--open-pr")
    assert retried.returncode == 0, retried.stderr
    assert json.loads(retried.stdout)["results"][0]["pr_url"] == "https://example.com/pr/1"
    assert rollout_state(repo, env) == "up-to-date"


def test_kit_release_takes_file_modes_from_git_not_the_checkout(tmp_path: Path) -> None:
    clone = tmp_path / "clone"
    git(tmp_path, "clone", "-q", "--no-local", str(ROOT), str(clone))

    def release(folder: str) -> tuple[str, int]:
        built = run_script(
            "kit-release",
            "build",
            "kit-v0.1.0",
            "--root",
            str(clone),
            "--out-dir",
            str(tmp_path / folder),
        )
        assert built.returncode == 0, built.stderr
        info = json.loads(built.stdout)
        with tarfile.open(info["tarball"], "r:gz") as tar:
            return info["sha256"], tar.getmember("scripts/gate").mode

    executable = release("first")
    (clone / "scripts" / "gate").chmod(0o644)
    assert release("second") == executable
    assert executable[1] == 0o755


def test_the_kit_ships_every_script_the_gate_runs() -> None:
    gate = (ROOT / "scripts" / "gate").read_text(encoding="utf-8")
    invoked = "\n".join(line for line in gate.splitlines() if "for path in " not in line)
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    recipe = makefile.split("\ngate-checks:\n")[1].split("\n\n")[0]
    run_by_the_gate = set(re.findall(r"scripts/[a-z-]+", invoked + recipe))
    named = {"scripts/verify-bootstrap", "scripts/live-bot", "scripts/verify-smoke"}
    assert named <= run_by_the_gate
    kit = runpy.run_path(str(ROOT / "scripts" / "kit-release"))["KIT_FILES"]
    assert run_by_the_gate - set(kit) == set()


def test_deploy_smoke_compares_the_status_before_following_a_redirect(tmp_path: Path) -> None:
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/moved":
                self.send_response(302)
                self.send_header("Location", "/ok")
                self.end_headers()
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok-live")

        def log_message(self, format: str, *args: object) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}/moved"
    config = tmp_path / "smoke.json"
    try:
        for expected, code in ((200, 1), (302, 0)):
            target = {"name": "moved", "url": url, "expect_status": expected}
            config.write_text(json.dumps({"targets": [target]}), encoding="utf-8")
            result = run_script("deploy-smoke", "--config", str(config))
            assert result.returncode == code, result.stdout + result.stderr
            assert json.loads(result.stdout)["results"][0]["status"] == 302
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("expected", [["ok"], 1, True, None, {"a": "b"}])
def test_deploy_smoke_refuses_a_body_expectation_that_is_not_a_string(
    tmp_path: Path, expected: object
) -> None:
    target = {"name": "a", "url": "http://127.0.0.1:1/", "expect_body_contains": expected}
    config = tmp_path / "smoke.json"
    config.write_text(json.dumps({"targets": [target]}), encoding="utf-8")
    result = run_script("deploy-smoke", "--config", str(config))
    assert result.returncode == 1
    assert "expect_body_contains must be a string" in result.stderr
    assert result.stdout == ""


@pytest.mark.parametrize("bad_scope", ["affected", "base", "only", "", None])
def test_merge_verdict_rejects_non_all_probe_scope(tmp_path: Path, bad_scope: str | None) -> None:
    _repo, head = make_probe_repo(tmp_path)
    gate = tmp_path / "verdict.json"
    write_valid_gate_verdict(gate, head)
    doc = json.loads(gate.read_text(encoding="utf-8"))
    if bad_scope is None:
        del doc["probes"]["scope"]
    else:
        doc["probes"]["scope"] = bad_scope
    gate.write_text(json.dumps(doc), encoding="utf-8")
    code, merged = merge_verdict(tmp_path, gate, head, *approve(head))
    assert (code, merged["status"], merged["merge_ready"]) == (1, "blocked", False)
    assert any("probes.scope" in reason for reason in merged["reasons"])


@pytest.mark.parametrize("bad_app_id", [999999, None])
def test_merge_verdict_requires_cursor_app_id_1210556(
    tmp_path: Path, bad_app_id: int | None
) -> None:
    _repo, head = make_probe_repo(tmp_path)
    gate = tmp_path / "verdict.json"
    write_valid_gate_verdict(gate, head)
    runs = [
        check_run("Cursor Bugbot", app="cursor", app_id=bad_app_id),
        check_run(SECURITY, app="cursor", app_id=1210556),
    ]
    code, doc = merge_verdict(tmp_path, gate, head, *approve(head), runs=runs)
    assert (code, doc["status"], doc["merge_ready"]) == (1, "blocked", False)
    assert "required check Cursor Bugbot from app cursor has not reported on HEAD" in doc["reasons"]


def test_merge_verdict_checks_total_count_paginates_and_pins_gh_host(tmp_path: Path) -> None:
    repo, head = make_probe_repo(tmp_path)
    gate = tmp_path / "verdict.json"
    write_valid_gate_verdict(gate, head)
    bad_checks = tmp_path / "bad-checks.json"
    bad_checks.write_text(
        json.dumps({"total_count": 5, "check_runs": CURSOR_RUNS}), encoding="utf-8"
    )
    bad = run_script(
        "merge-verdict",
        "--repo",
        "Sz3yan/szejo-build",
        "--head",
        head,
        "--repo-dir",
        str(repo),
        "--gate-verdict",
        str(gate),
        "--checks-json",
        str(bad_checks),
        *approve(head),
    )
    assert bad.returncode == 1
    assert "total_count mismatch" in bad.stderr

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "gh.log"
    gh_stub = bin_dir / "gh"
    page1 = json.dumps({"total_count": 2, "check_runs": [CURSOR_RUNS[0]]})
    page2 = json.dumps({"total_count": 2, "check_runs": [CURSOR_RUNS[1]]})
    gh_stub.write_text(
        "#!/bin/sh\n"
        f'printf "GH_HOST=%s %s\\n" "$GH_HOST" "$*" >> "{log}"\n'
        f"printf '%s\\n%s\\n' '{page1}' '{page2}'\n",
        encoding="utf-8",
    )
    gh_stub.chmod(0o755)
    env = {
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "GH_HOST": "evil.example.com",
    }
    ok = run_script(
        "merge-verdict",
        "--repo",
        "Sz3yan/szejo-build",
        "--head",
        head,
        "--repo-dir",
        str(repo),
        "--gate-verdict",
        str(gate),
        *approve(head),
        env=env,
    )
    assert ok.returncode == 0, ok.stderr
    assert json.loads(ok.stdout)["merge_ready"] is True
    logged = log.read_text(encoding="utf-8")
    assert "GH_HOST=github.com " in logged
    assert "--paginate" in logged

    gh_stub.write_text(
        "#!/bin/sh\n"
        f"printf '%s\\n' '{json.dumps({'total_count': 3, 'check_runs': [CURSOR_RUNS[0]]})}'\n",
        encoding="utf-8",
    )
    truncated = run_script(
        "merge-verdict",
        "--repo",
        "Sz3yan/szejo-build",
        "--head",
        head,
        "--repo-dir",
        str(repo),
        "--gate-verdict",
        str(gate),
        *approve(head),
        env=env,
    )
    assert truncated.returncode == 1
    assert "total_count mismatch" in truncated.stderr


def test_merge_verdict_rejects_fewer_probes_than_head_probes_json(tmp_path: Path) -> None:
    repo, head = make_probe_repo(tmp_path, count=3)
    gate = tmp_path / "verdict.json"
    write_valid_gate_verdict(gate, head, total=1)
    code, doc = merge_verdict(tmp_path, gate, head, *approve(head), repo_dir=repo)
    assert (code, doc["status"], doc["merge_ready"]) == (1, "blocked", False)
    assert any("all 3 probes in HEAD:probes.json" in reason for reason in doc["reasons"])

    write_valid_gate_verdict(gate, head, total=3)
    code, doc = merge_verdict(tmp_path, gate, head, *approve(head), repo_dir=repo)
    assert (code, doc["merge_ready"]) == (0, True), doc["reasons"]

    no_probes_repo = tmp_path / "no-probes-repo"
    no_probes_repo.mkdir()
    git(no_probes_repo, "init", "-q", "-b", "main")
    git(
        no_probes_repo,
        "-c",
        "user.name=t",
        "-c",
        "user.email=t",
        "commit",
        "-q",
        "--allow-empty",
        "-m",
        "empty",
    )
    empty_head = git(no_probes_repo, "rev-parse", "HEAD")
    write_valid_gate_verdict(gate, empty_head, total=3)
    checks = tmp_path / "empty-runs.json"
    checks.write_text(json.dumps(CURSOR_RUNS), encoding="utf-8")
    missing = run_script(
        "merge-verdict",
        "--repo",
        "Sz3yan/szejo-build",
        "--head",
        empty_head,
        "--repo-dir",
        str(no_probes_repo),
        "--gate-verdict",
        str(gate),
        "--checks-json",
        str(checks),
        *approve(empty_head),
    )
    assert missing.returncode == 1
    assert "cannot read probes.json" in missing.stderr


@pytest.mark.parametrize(
    "bad_entry",
    [
        {"name": "Cursor Bugbot", "app": "cursor"},
        {"name": "Cursor Bugbot", "app": "cursor", "app_id": None},
        {"name": "Cursor Bugbot", "app": "cursor", "app_id": "1210556"},
        {"name": "Cursor Bugbot", "app": "cursor", "app_id": 0},
        {"name": "Cursor Bugbot", "app": "cursor", "app_id": -1},
        {"name": "Cursor Bugbot", "app": "cursor", "app_id": True},
        {"name": "Cursor Bugbot", "app": "", "app_id": 1210556},
    ],
)
def test_kit_config_requires_positive_integer_app_id_on_required_checks(
    tmp_path: Path, bad_entry: dict[str, Any]
) -> None:
    cfg = tmp_path / "kit.json"
    cfg.write_text(json.dumps({"required_checks": [bad_entry]}), encoding="utf-8")
    res = run_script("kit-config", "validate", "--file", str(cfg))
    assert res.returncode == 1


@pytest.mark.parametrize("bad_words", [[""], ["secret", ""], ["bad word"], "secret"])
def test_sy_only_words_rejects_empty_and_invalid_entries(tmp_path: Path, bad_words: object) -> None:
    cfg = tmp_path / "kit.json"
    cfg.write_text(json.dumps({"sy_only_words": bad_words}), encoding="utf-8")
    res = run_script("kit-config", "validate", "--file", str(cfg))
    assert res.returncode == 1

    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    git(repo, "config", "user.name", "Test")
    git(repo, "config", "user.email", "test")
    (repo / ".szejo").mkdir()
    (repo / ".szejo" / "kit.json").write_text(
        json.dumps({"sy_only_words": bad_words}), encoding="utf-8"
    )
    (repo / "src").mkdir()
    (repo / "src" / "plain.py").write_text("x = 1\n", encoding="utf-8")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "base")
    base = git(repo, "rev-parse", "HEAD")
    (repo / "src" / "plain.py").write_text("x = 2\n", encoding="utf-8")
    git(repo, "commit", "-q", "-am", "change")
    head = git(repo, "rev-parse", "HEAD")
    checked = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "gate-protected"), base, head],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )
    assert checked.returncode != 0


def test_sy_only_words_matches_unicode_folds_and_empty_list_matches_nothing(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    git(repo, "config", "user.name", "Test")
    git(repo, "config", "user.email", "test")
    (repo / ".szejo").mkdir()
    (repo / ".szejo" / "kit.json").write_text(json.dumps({"sy_only_words": []}), encoding="utf-8")
    (repo / "src").mkdir()
    (repo / "src" / "plain.py").write_text("x = 1\n", encoding="utf-8")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "base")
    base = git(repo, "rev-parse", "HEAD")
    (repo / "src" / "plain.py").write_text("x = 2\n", encoding="utf-8")
    git(repo, "commit", "-q", "-am", "plain change")
    head = git(repo, "rev-parse", "HEAD")
    empty_res = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "gate-protected"), base, head],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )
    assert empty_res.returncode == 0, empty_res.stdout + empty_res.stderr

    (repo / ".szejo" / "kit.json").write_text(
        json.dumps({"sy_only_words": ["secret", "oidc"]}), encoding="utf-8"
    )
    git(repo, "commit", "-q", "-am", "add sy_only_words")
    base2 = git(repo, "rev-parse", "HEAD")
    for name in ("src/\u017fecret.py", "src/o\u0130dc_client.py"):
        (repo / name).write_text("x = 1\n", encoding="utf-8")
        git(repo, "add", name)
        git(repo, "commit", "-q", "-m", f"add {name}")
        cur = git(repo, "rev-parse", "HEAD")
        res = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "gate-protected"), base2, cur],
            cwd=repo,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 3, f"{name}: {res.stdout + res.stderr}"
        assert "sy-only path changed:" in res.stdout
        git(repo, "reset", "--hard", "-q", base2)
