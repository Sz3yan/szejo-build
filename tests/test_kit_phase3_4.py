from __future__ import annotations

import hashlib
import http.server
import json
import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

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
