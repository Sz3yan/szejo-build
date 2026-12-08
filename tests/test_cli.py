from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import time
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


def test_daemon_exits_cleanly_on_sigterm() -> None:
    proc = subprocess.Popen(
        [sys.executable, "-m", "szejo", "daemon"],
        cwd=REPO_ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    time.sleep(0.2)
    assert proc.poll() is None
    os.kill(proc.pid, signal.SIGTERM)
    returncode = proc.wait(timeout=5)
    assert returncode == 0
