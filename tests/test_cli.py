from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import urllib.request
from pathlib import Path

import pytest

from szejo import __version__

REPO_ROOT = Path(__file__).resolve().parents[1]


def _run(args: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "szejo", *args],
        cwd=cwd or REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_help_lists_stub_groups() -> None:
    for args in (["--help"], ["help"]):
        result = _run(args)
        assert result.returncode == 0
        for name in (
            "up",
            "down",
            "status",
            "sandbox",
            "doctor",
            "discover",
            "register",
            "network",
            "env",
            "secrets",
            "deploy",
            "daemon",
            "audit",
        ):
            assert name in result.stdout


def test_version() -> None:
    result = _run(["--version"])
    assert result.returncode == 0
    assert __version__ in result.stdout


@pytest.mark.parametrize(
    "args",
    [
        ["deploy"],
    ],
)
def test_stubs_exit_nonzero_with_message(args: list[str]) -> None:
    result = _run(args)
    assert result.returncode == 1
    assert "not implemented yet" in result.stderr


def test_stub_discovers_szejo_from_repo_root() -> None:
    result = _run(["deploy"])
    assert result.returncode == 1
    assert "not implemented yet" in result.stderr
    assert "no .szejo/" not in result.stderr


def test_stub_fails_when_szejo_missing(tmp_path: Path) -> None:
    result = _run(["deploy"], cwd=tmp_path)
    assert result.returncode == 1
    assert "no .szejo/" in result.stderr


def test_doctor_passes_on_committed_examples(tmp_path: Path) -> None:
    shutil.copytree(REPO_ROOT / ".szejo", tmp_path / ".szejo", ignore=_local_only)
    result = _run(["doctor"], cwd=tmp_path)
    assert result.returncode == 0, result.stderr
    assert "doctor passed" in result.stdout
    verified = _run(["audit", "verify"], cwd=tmp_path)
    assert verified.returncode == 0, verified.stderr
    assert "1 events, chain intact" in verified.stdout


def _local_only(directory: str, names: list[str]) -> list[str]:
    return [name for name in names if name.startswith("audit")]


def test_network_env_secrets_sandbox_require_subcommand() -> None:
    for name in ("network", "env", "secrets", "sandbox"):
        result = _run([name])
        assert result.returncode == 1
        assert "usage:" in result.stderr.lower()


def test_sandbox_help_lists_lifecycle() -> None:
    result = _run(["sandbox", "--help"])
    assert result.returncode == 0
    for name in ("create", "exec", "attach", "interrupt", "reap", "down", "ls", "pool"):
        assert name in result.stdout


def _daemon_repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    shutil.copytree(
        REPO_ROOT / ".szejo",
        root / ".szejo",
        ignore=lambda _d, names: [n for n in names if n.startswith("audit")],
    )
    shutil.copy(root / ".szejo" / "bot.example.json", root / ".szejo" / "bot.json")
    return root


def _start_daemon(root: Path, *extra: str) -> subprocess.Popen[str]:
    env = {**os.environ, "SZEJO_API_DIR": str(REPO_ROOT / "api")}
    return subprocess.Popen(
        [sys.executable, "-m", "szejo", "daemon", "--port", "0", *extra],
        cwd=root,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )


def test_daemon_serves_health_and_exits_cleanly_on_sigterm(tmp_path: Path) -> None:
    proc = _start_daemon(_daemon_repo(tmp_path))
    assert proc.stdout is not None
    ready = proc.stdout.readline()
    assert ready.startswith("szejod listening on http://127.0.0.1:"), ready
    url = ready.split()[-1]
    with urllib.request.urlopen(url + "/v1/build/health", timeout=5) as response:
        assert json.loads(response.read()) == {"status": "ok"}
    os.kill(proc.pid, signal.SIGTERM)
    out, _ = proc.communicate(timeout=10)
    assert proc.returncode == 0
    assert "szejod stopped" in out


def test_daemon_refuses_without_bot_config(tmp_path: Path) -> None:
    root = _daemon_repo(tmp_path)
    (root / ".szejo" / "bot.json").unlink()
    result = _run(["daemon", "--port", "0"], cwd=root)
    assert result.returncode == 1
    assert "bot.json" in result.stderr


def test_daemon_refuses_non_loopback_without_flag(tmp_path: Path) -> None:
    result = _run(["daemon", "--host", "0.0.0.0", "--port", "0"], cwd=_daemon_repo(tmp_path))
    assert result.returncode == 1
    assert "--allow-non-loopback" in result.stderr
