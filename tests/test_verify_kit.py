from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CURRENT = ".szejo/verify/drive.py"
LEGACY = ".claude/skills/verify-szejo-bot/drive.py"
COPIED = (
    ".szejo/verify/szb",
    ".szejo/merge-class.json",
    "scripts/gate-protected",
    "scripts/merge-class",
    "scripts/verdict",
)
STUBBED = (
    "scripts/hygiene",
    "scripts/live-bot",
    "scripts/mypy-ratchet",
    "scripts/verify-smoke",
)
DROPPED_ENV = ("GIT_", "MAKE", "MFLAGS", "GNUMAKE", "PYTEST_", "SZB_")


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def write(path: Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(mode)


def commit(repo: Path, message: str) -> str:
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", message)
    return git(repo, "rev-parse", "HEAD")


def stub(path: Path) -> None:
    write(path, "#!/bin/sh\nexit 0\n", 0o755)


def stub_gate(path: Path) -> None:
    real = (ROOT / "scripts" / "gate").read_text()
    found = re.search(r"^require_clean\(\) \{\n.*?^\}\n", real, re.MULTILINE | re.DOTALL)
    assert found is not None
    write(path, f"#!/usr/bin/env bash\nset -euo pipefail\n{found[0]}require_clean\n", 0o755)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    for name in COPIED:
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / name, repo / name)
    for name in STUBBED:
        stub(repo / name)
    stub_gate(repo / "scripts" / "gate")
    ignored = "__pycache__/\n.ruff_cache/\n.mypy_cache/\n.pytest_cache/\n"
    write(repo / ".gitignore", ignored)
    write(repo / "Makefile", "check-environment:\n\t@true\n")
    write(repo / "pyproject.toml", '[tool.pytest.ini_options]\ntestpaths = ["tests"]\n')
    write(repo / "src" / "mypy.py", "")
    write(repo / "tests" / "test_ok.py", "def test_ok() -> None:\n    pass\n")
    git(repo, "init", "-q", "-b", "main")
    git(repo, "remote", "add", "origin", "https://github.com/example/repo.git")
    commit(repo, "base")
    git(repo, "checkout", "-q", "-b", "pr")
    return repo


def check(repo: Path, tmp_path: Path) -> tuple[subprocess.CompletedProcess[str], Path]:
    for name in ("gitleaks", "docker"):
        stub(tmp_path / "tools" / name)
    write(tmp_path / "bot" / CURRENT, "")
    write(tmp_path / "live" / "bot.env", "")
    env = {k: v for k, v in os.environ.items() if not k.startswith(DROPPED_ENV)}
    env |= {
        "PATH": f"{tmp_path / 'tools'}{os.pathsep}{env['PATH']}",
        "SZB_RUNS": str(tmp_path / "runs"),
        "SZB_SHIM": str(tmp_path / "shim"),
        "SZB_BOT_CHECKOUT": str(tmp_path / "bot"),
        "SZEJO_LIVE_BOT_ROOT": str(tmp_path / "live"),
    }
    done = subprocess.run(
        [str(repo / ".szejo" / "verify" / "szb"), "check", "main"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    (folder,) = (tmp_path / "runs").glob("check-*")
    return done, folder / "verdict.json"


@pytest.mark.parametrize(
    ("name", "merge_class", "verdict"),
    [
        ("notes.md", "auto-mergeable", "VERIFIED"),
        ("src/szejo/auth.py", "sy-only", "WAITS-FOR-SY"),
        (".szejo/verify/features/new.md", "sy-only", "WAITS-FOR-SY"),
    ],
)
def test_szb_check_writes_a_verdict_for_the_head(
    repo: Path, tmp_path: Path, name: str, merge_class: str, verdict: str
) -> None:
    write(repo / name, "")
    head = commit(repo, "change")
    done, path = check(repo, tmp_path)
    assert done.returncode == 0, done.stdout + done.stderr
    document = json.loads(path.read_text())
    assert document["kind"] == "verify"
    assert document["head"] == head
    assert document["base"] == git(repo, "rev-parse", "main")
    assert (document["merge_class"], document["verdict"]) == (merge_class, verdict)
    assert document["skipped"] == 0
    assert {"name": "pytest", "result": "passed"} in document["steps"]


def test_szb_check_does_not_verify_an_uncommitted_tree(repo: Path, tmp_path: Path) -> None:
    write(repo / "notes.md", "")
    write(
        repo / ".git" / "gate-probes.json",
        '{"scope": "all", "total": 1, "caught": 1, "survived": 0, "stale": 0}',
    )
    done, path = check(repo, tmp_path)
    assert done.returncode == 0, done.stdout + done.stderr
    document = json.loads(path.read_text())
    assert document["verdict"] == "VERIFIED-HERE-PARTIAL"
    assert {"name": "gate", "result": "partial"} in document["steps"]
    assert document["probes"]["total"] == 0


def test_szb_check_fails_a_failing_test_in_an_uncommitted_tree(repo: Path, tmp_path: Path) -> None:
    write(repo / "tests" / "test_bad.py", "def test_bad() -> None:\n    assert False\n")
    done, path = check(repo, tmp_path)
    assert done.returncode == 1, done.stdout + done.stderr
    assert json.loads(path.read_text())["verdict"] == "FAILED"


def test_szb_check_records_a_failing_test(repo: Path, tmp_path: Path) -> None:
    write(repo / "tests" / "test_bad.py", "def test_bad() -> None:\n    assert False\n")
    commit(repo, "change")
    done, path = check(repo, tmp_path)
    assert done.returncode == 1, done.stdout + done.stderr
    assert json.loads(path.read_text())["verdict"] == "FAILED"


def test_szb_check_writes_no_verdict_for_a_skipped_test(repo: Path, tmp_path: Path) -> None:
    write(
        repo / "tests" / "test_skip.py",
        "import pytest\n\n\ndef test_skip() -> None:\n    pytest.skip('no')\n",
    )
    commit(repo, "change")
    done, path = check(repo, tmp_path)
    assert done.returncode == 1, done.stdout + done.stderr
    assert "verdict: FAILED" in done.stdout
    assert not path.exists()


@pytest.mark.parametrize(
    ("present", "chosen"),
    [((CURRENT,), CURRENT), ((LEGACY,), LEGACY), ((CURRENT, LEGACY), CURRENT), ((), CURRENT)],
)
def test_live_bot_finds_the_bot_driver(
    tmp_path: Path, present: tuple[str, ...], chosen: str
) -> None:
    loader = SourceFileLoader("live_bot", str(ROOT / "scripts" / "live-bot"))
    spec = importlib.util.spec_from_loader("live_bot", loader)
    assert spec is not None
    live_bot = importlib.util.module_from_spec(spec)
    loader.exec_module(live_bot)
    for name in present:
        write(tmp_path / name, "")
    assert live_bot.drive_path(tmp_path) == tmp_path / chosen
