from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "gate-protected"

PYPROJECT = """[project]
name = "x"
dependencies = ["a"]

[tool.ruff.lint]
select = ["E", "BLE"]
"""


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        check=True,
    ).stdout


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init", "-q", "-b", "main")
    for name, text in {
        "scripts/gate": "#!/bin/sh\nexit 1\n",
        "Makefile": "gate:\n\ttrue\n",
        "pyproject.toml": PYPROJECT,
        "tests/test_a.py": "def test_a():\n    assert True\n",
        "src/a.py": "x = 1\n",
    }.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-q", "-m", "base")
    git(tmp_path, "checkout", "-q", "-b", "pr")
    return tmp_path


def check(repo: Path) -> subprocess.CompletedProcess[str]:
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "change")
    return subprocess.run(
        ["python3", str(SCRIPT), "main", "pr"], cwd=repo, capture_output=True, text=True
    )


def test_an_ordinary_change_passes(repo):
    (repo / "src" / "a.py").write_text("x = 2\n")
    assert check(repo).returncode == 0


def test_a_gate_that_always_succeeds_is_flagged(repo):
    (repo / "scripts" / "gate").write_text("#!/bin/sh\nexit 0\n")
    result = check(repo)
    assert result.returncode == 3
    assert "scripts/gate" in result.stdout


def test_a_makefile_edit_is_flagged(repo):
    (repo / "Makefile").write_text("gate:\n\t@echo skipped\n")
    assert check(repo).returncode == 3


def test_a_deleted_test_is_flagged(repo):
    (repo / "tests" / "test_a.py").unlink()
    result = check(repo)
    assert result.returncode == 3
    assert "tests/test_a.py" in result.stdout


def test_loosened_lint_config_is_flagged(repo):
    (repo / "pyproject.toml").write_text(PYPROJECT.replace('"E", "BLE"', '"E"'))
    result = check(repo)
    assert result.returncode == 3
    assert "tool.ruff" in result.stdout


def test_a_new_dependency_alone_is_not_flagged(repo):
    (repo / "pyproject.toml").write_text(PYPROJECT.replace('["a"]', '["a", "b"]'))
    assert check(repo).returncode == 0


def test_the_ship_path_verifies_before_it_merges():
    gate = (ROOT / "scripts" / "gate").read_text()
    body = gate.split("merge_pr() {")[1].split("ship_pr() {")[0]
    assert body.index('verify_pr "$number"') < body.index("ready_for_review")
    assert body.index('verify_pr "$number"') < body.index("merge_method=squash")
