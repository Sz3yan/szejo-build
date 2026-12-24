import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

LINT_CASES = {
    "F401": "import os\n",
    "BLE001": "def f():\n    try:\n        return 1\n    except Exception:\n        return 2\n",
    "S110": "def f():\n    try:\n        return 1\n    except Exception:\n        pass\n",
    "SIM105": "def f():\n    try:\n        int('a')\n    except ValueError:\n        pass\n",
}


@pytest.fixture
def scratch(tmp_path):
    shutil.copy(ROOT / "pyproject.toml", tmp_path / "pyproject.toml")
    (tmp_path / "src").mkdir()
    (tmp_path / "tests").mkdir()
    return tmp_path


def tool(scratch: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", *args],
        cwd=scratch,
        capture_output=True,
        text=True,
        check=False,
    )


def test_the_clean_scratch_project_passes_every_tool(scratch):
    (scratch / "src" / "probe.py").write_text("X: int = 1\n")
    (scratch / "tests" / "test_probe.py").write_text("def test_ok():\n    assert True\n")
    assert tool(scratch, "ruff", "check", "--no-cache", "src", "tests").returncode == 0
    assert tool(scratch, "ruff", "format", "--check", "--no-cache", "src", "tests").returncode == 0
    assert tool(scratch, "mypy", "--config-file", "pyproject.toml").returncode == 0
    assert tool(scratch, "pytest", "-q", "-p", "no:cacheprovider").returncode == 0


@pytest.mark.parametrize("code", sorted(LINT_CASES))
def test_ruff_check_fails_on_each_rule_the_gate_relies_on(scratch, code):
    (scratch / "src" / "probe.py").write_text(LINT_CASES[code])
    result = tool(scratch, "ruff", "check", "--no-cache", "src")
    assert result.returncode != 0
    assert code in result.stdout


def test_ruff_format_check_fails_on_unformatted_code(scratch):
    (scratch / "src" / "probe.py").write_text("x=1\n")
    assert tool(scratch, "ruff", "format", "--check", "--no-cache", "src").returncode != 0


def test_mypy_fails_on_a_type_error(scratch):
    (scratch / "src" / "probe.py").write_text("x: int = 'a'\n")
    assert tool(scratch, "mypy", "--config-file", "pyproject.toml").returncode != 0


def test_pytest_fails_on_a_failing_test(scratch):
    (scratch / "tests" / "test_probe.py").write_text("def test_bad():\n    assert False\n")
    assert tool(scratch, "pytest", "-q", "-p", "no:cacheprovider").returncode != 0


def test_gitleaks_catches_a_planted_key(scratch):
    gitleaks = shutil.which("gitleaks") or str(Path.home() / ".local/bin/gitleaks")
    if not Path(gitleaks).exists():
        pytest.skip("gitleaks is installed by the gate on first run")
    planted = "AKIA" + "IOSFODNN7" + "EXAMPLQ"
    (scratch / "src" / "probe.py").write_text(f'AWS = "{planted}"\n')
    result = subprocess.run(
        [gitleaks, "dir", "--no-banner", "--redact", "--exit-code", "1", "src"],
        cwd=scratch,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0


def gate_checks(tmp_path: Path, **env: str) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    log = tmp_path / "calls.log"
    for name in (
        "bin/ruff",
        "bin/python3",
        "bin/pytest",
        "scripts/mypy-ratchet",
        "scripts/hygiene",
        "scripts/verify-smoke",
    ):
        stub = tmp_path / name
        stub.parent.mkdir(exist_ok=True)
        stub.write_text(f'#!/bin/sh\necho "{stub.name} $*" >> "{log}"\n')
        stub.chmod(0o755)
    shutil.copy(ROOT / "Makefile", tmp_path / "Makefile")
    inherited = {k: v for k, v in os.environ.items() if not k.startswith(("MAKE", "MFLAGS"))}
    result = subprocess.run(
        ["make", "gate-checks"],
        cwd=tmp_path,
        env=inherited | {"PATH": f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}"} | env,
        capture_output=True,
        text=True,
        check=False,
    )
    return result, log.read_text().splitlines() if log.exists() else []


def test_gate_checks_fails_before_any_step_when_docker_is_unavailable(tmp_path):
    result, calls = gate_checks(tmp_path, DOCKER_HOST="unix:///nonexistent.sock")
    assert result.returncode != 0
    assert "Docker is unavailable" in result.stderr
    assert "tests/test_sandbox_egress.py" in result.stderr
    assert calls == []


def test_gate_checks_runs_the_whole_suite_when_docker_answers(tmp_path):
    docker = tmp_path / "bin" / "docker"
    docker.parent.mkdir()
    docker.write_text("#!/bin/sh\nexit 0\n")
    docker.chmod(0o755)
    result, calls = gate_checks(tmp_path)
    assert result.returncode == 0, result.stderr
    assert [call for call in calls if call.startswith("pytest")] == ["pytest "]
