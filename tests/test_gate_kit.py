from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from test_gate_probes import MergeRun, write

ROOT = Path(__file__).resolve().parents[1]
OLD_SKIP_ALLOWANCE = "_".join(("SZEJO", "ALLOW", "SKIPS"))
FAILING = "def test_planted():\n    assert False, 'planted'\n"
PASSING = "def test_ok():\n    assert True\n"
SKIPPING = "import pytest\n\ndef test_planted():\n    pytest.skip('planted')\n"
SZEJO = ".szejo/bin/szejo"
DROP_PLANTED = (
    "def pytest_collection_modifyitems(items):\n"
    "    items[:] = [item for item in items if item.name != 'test_planted']\n"
)


@pytest.fixture
def planted(tmp_path):
    repo = tmp_path / "repo"
    for name in ("Makefile", "scripts/gate", SZEJO, "tests/conftest.py"):
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / name, repo / name)
    tools = {
        "bin/python3": "#!/bin/sh\n"
        '[ "$1 $2" = "-m mypy" ] && exit 0\n'
        f'exec "{sys.executable}" "$@"\n',
        "bin/pytest": f'#!/bin/sh\nexec "{sys.executable}" -m pytest -p no:cacheprovider "$@"\n',
        "bin/gitleaks": '#!/bin/sh\ntest -z "$GITLEAKS_CONFIG$GITLEAKS_CONFIG_TOML"\n',
        "bin/ruff": "#!/bin/sh\n",
        "bin/docker": "#!/bin/sh\n",
        "bin/gh": "#!/bin/sh\nexit 1\n",
        "scripts/live-bot": '#!/bin/sh\nshift\nexec "$@"\n',
        "scripts/mypy-ratchet": "#!/bin/sh\n",
        "scripts/hygiene": "#!/bin/sh\n",
        "scripts/verify-smoke": "#!/bin/sh\n",
    }
    files = {
        **tools,
        ".szejo/environment.json": "{}\n",
        ".cursor/environment.json": "{}\n",
        "pyproject.toml": '[tool.pytest.ini_options]\ntestpaths = ["tests"]\n',
        "tests/test_planted.py": FAILING,
        "tests/test_ok.py": PASSING,
        ".gitignore": "__pycache__/\n",
    }
    for name, body in files.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(body)
    for name in tools:
        (repo / name).chmod(0o755)
    git(repo, "init", "-q")
    git(repo, "remote", "add", "origin", ".")
    commit(repo)
    return repo


def git(repo: Path, *args: str) -> None:
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.com"]
    subprocess.run(["git", "-C", str(repo), *identity, *args], check=True)


def commit(repo: Path) -> None:
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "x", "--allow-empty")


def run(repo: Path, command: list[str], extra: dict[str, str]) -> subprocess.CompletedProcess[str]:
    dropped = ("MAKE", "MFLAGS", "GNUMAKE", "PYTEST_", "GITLEAKS_")
    env = {k: v for k, v in os.environ.items() if not k.startswith(dropped)}
    env["PATH"] = f"{repo / 'bin'}{os.pathsep}{env['PATH']}"
    return subprocess.run(
        command, cwd=repo, env=env | extra, capture_output=True, text=True, check=False
    )


def refused(repo: Path, command: list[str], extra: dict[str, str]) -> str:
    result = run(repo, command, extra)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert not (repo / ".git" / "local-gate-pass").exists(), output
    return output


@pytest.mark.parametrize("command", [["make", "gate"], [SZEJO, "gate"]])
def test_the_planted_gate_passes_and_stamps_when_every_test_passes(planted, command):
    (planted / "tests" / "test_planted.py").write_text(PASSING)
    commit(planted)
    result = run(planted, command, {"GITLEAKS_CONFIG": "x", "GITLEAKS_CONFIG_TOML": "x"})
    assert result.returncode == 0, result.stdout + result.stderr
    assert (planted / ".git" / "local-gate-pass").exists()


@pytest.mark.parametrize("command", [["make", "gate"], [SZEJO, "gate"]])
@pytest.mark.parametrize("env", [{}, {OLD_SKIP_ALLOWANCE: "1"}], ids=["plain", "allowance"])
def test_a_planted_skip_fails_the_gate(planted, command, env):
    (planted / "tests" / "test_planted.py").write_text(SKIPPING)
    commit(planted)
    assert "skipped instead of run" in refused(planted, command, env)


def test_the_old_skip_allowance_does_nothing_for_pytest_itself(planted):
    (planted / "tests" / "test_planted.py").write_text(SKIPPING)
    result = run(planted, ["pytest"], {OLD_SKIP_ALLOWANCE: "1"})
    assert result.returncode != 0, result.stdout + result.stderr
    assert "skipped instead of run" in result.stdout


@pytest.mark.parametrize(
    ("command", "env"),
    [
        (["make", "gate"], {}),
        (["make", "gate"], {"MAKEFLAGS": "-e", "PYTHON": "/bin/true"}),
        (["make", "gate", "PYTHON=/bin/true"], {}),
        (["make", "gate"], {"MAKEFLAGS": "SHELL=/bin/true"}),
        (["make", "gate", "SHELL=/bin/true"], {}),
        (["make", "gate", ".SHELLFLAGS=-n -c"], {}),
        (["make", "gate"], {"PYTEST_ADDOPTS": "--collect-only"}),
    ],
)
def test_no_override_gets_a_failing_test_past_the_gate(planted, command, env):
    assert "1 failed" in refused(planted, command, env)


def test_an_inherited_pytest_plugin_cannot_drop_the_failing_test(planted, tmp_path):
    (tmp_path / "drop_planted.py").write_text(DROP_PLANTED)
    env = {"PYTEST_PLUGINS": "drop_planted", "PYTHONPATH": str(tmp_path)}
    assert "1 failed" in refused(planted, ["make", "gate"], env)


@pytest.mark.parametrize(
    "override",
    [
        ["CURSOR_ENV=.szejo/environment.json"],
        ["SZEJO_ENV=.cursor/environment.json"],
        ["MAKE=true"],
    ],
)
def test_no_override_gets_a_drifted_environment_past_the_gate(planted, override):
    (planted / "tests" / "test_planted.py").write_text(PASSING)
    (planted / ".cursor" / "environment.json").write_text('{"a": 1}\n')
    commit(planted)
    assert "check-environment" in refused(planted, ["make", "gate", *override], {})


@pytest.mark.parametrize("flag", ["-i", "-n", "-q", "-t"])
def test_make_flags_that_skip_or_ignore_checks_are_refused(planted, flag):
    assert "refuses them" in refused(planted, ["make", flag, "gate"], {})
    assert "refuses them" in refused(planted, ["make", "gate"], {"MAKEFLAGS": flag})


@pytest.mark.parametrize("argument", ["-i", "PYTHON=/bin/true", "SHELL=/bin/true", "types"])
def test_the_szejo_gate_takes_no_arguments(planted, argument):
    assert "takes no arguments" in refused(planted, [SZEJO, "gate", argument], {})


@pytest.mark.parametrize("arguments", [[], ["PR=1", "-i"], ["SHELL=/bin/true"], ["PR=x"]])
def test_the_szejo_merge_takes_only_a_pr_number(planted, arguments):
    assert "usage: merge PR=<n>" in refused(planted, [SZEJO, "merge", *arguments], {})


def test_the_check_wait_cannot_be_shortened():
    assert "GATE_CHECK_" not in (ROOT / "scripts" / "gate").read_text()


def test_a_failed_cloud_setup_fails_the_install(tmp_path):
    for name, body in {
        ".szejo/install.sh": (ROOT / ".szejo" / "install.sh").read_text(),
        "scripts/cloud-setup": "echo 'cloud-setup: not ready: pull x'\n"
        "echo 'toomanyrequests: 429 Too Many Requests'\nexit 7\n",
        "bin/curl": "#!/bin/sh\n",
    }.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(body)
    (tmp_path / "bin" / "curl").chmod(0o755)
    env = os.environ | {
        "PATH": f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}",
        "_".join(("SZEJO", "ALLOW", "DOCKER", "429")): "1",
    }
    result = subprocess.run(
        ["bash", str(tmp_path / ".szejo" / "install.sh")],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 7, result.stdout + result.stderr
    assert "install: ready" not in result.stdout


@pytest.mark.parametrize(
    "path", [".github/workflows/x.yml", ".gitleaks.toml", "scripts/verify-smoke"]
)
def test_gate_config_changes_wait_for_sy(tmp_path, path):
    git(tmp_path, "init", "-q", "-b", "main")
    commit(tmp_path)
    git(tmp_path, "checkout", "-q", "-b", "pr")
    (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / path).write_text("x\n")
    commit(tmp_path)
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "gate-protected"), "main", "pr"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 3
    assert path in result.stdout


IGNORE_PLANTED = "addopts = --ignore=tests/test_planted.py\n"
GATES = [["make", "gate"], [SZEJO, "gate"], ["make", "check"]]


@pytest.mark.parametrize("command", GATES)
@pytest.mark.parametrize(
    ("name", "section"),
    [
        (".pytest.ini", "[pytest]"),
        ("pytest.ini", "[pytest]"),
        ("tox.ini", "[pytest]"),
        ("setup.cfg", "[tool:pytest]"),
    ],
)
def test_a_committed_pytest_config_cannot_hide_a_failing_test(planted, command, name, section):
    (planted / name).write_text(f"{section}\n{IGNORE_PLANTED}")
    commit(planted)
    assert "1 failed" in refused(planted, command, {})


STRAY = "conftest.py other than tests/conftest.py"
UNTRACKED = "gate: commit or remove these first"
IGNORED = "gate: ignored files that can change the run"


@pytest.mark.parametrize("command", GATES)
@pytest.mark.parametrize(
    "path",
    ["conftest.py", "src/conftest.py", "tests/sub/conftest.py", "tests/node_modules/conftest.py"],
)
@pytest.mark.parametrize("state", ["tracked", "untracked", "ignored"])
def test_only_the_tests_conftest_is_allowed(planted, command, path, state):
    if state == "ignored":
        with (planted / ".gitignore").open("a") as ignore:
            ignore.write(f"/{path}\n")
        commit(planted)
    (planted / path).parent.mkdir(exist_ok=True)
    (planted / path).write_text(DROP_PLANTED)
    if state == "tracked":
        commit(planted)
    by_the_gate = {"untracked": UNTRACKED, "ignored": IGNORED}
    expected = STRAY if command == ["make", "check"] else by_the_gate.get(state, STRAY)
    output = refused(planted, command, {})
    assert expected in output
    assert path.split("/")[0] in output


@pytest.mark.parametrize("command", GATES)
def test_a_symlinked_folder_cannot_bring_in_a_conftest(planted, command):
    (planted / "node_modules" / "x").mkdir(parents=True)
    (planted / "node_modules" / "x" / "conftest.py").write_text(DROP_PLANTED)
    (planted / "tests" / "sub").symlink_to("../node_modules/x")
    commit(planted)
    assert STRAY in refused(planted, command, {})


@pytest.mark.parametrize("command", [["make", "gate"], [SZEJO, "gate"]])
@pytest.mark.parametrize(
    "path", [".pytest.ini", "tests/pytest.ini", "tests/test_extra.py", "src/helper.py", "a.pth"]
)
def test_an_ignored_file_that_can_change_the_run_is_refused(planted, command, path):
    (planted / "tests" / "test_planted.py").write_text(PASSING)
    with (planted / ".gitignore").open("a") as ignore:
        ignore.write(f"/{path}\n")
    commit(planted)
    (planted / path).parent.mkdir(exist_ok=True)
    (planted / path).write_text("")
    output = refused(planted, command, {})
    assert IGNORED in output
    assert path in output


@pytest.mark.parametrize("command", [["make", "gate"], [SZEJO, "gate"]])
def test_an_untracked_file_is_refused(planted, command):
    (planted / "tests" / "test_planted.py").write_text(PASSING)
    commit(planted)
    (planted / "notes.txt").write_text("")
    assert UNTRACKED in refused(planted, command, {})


def test_ordinary_ignored_leftovers_do_not_fail_the_gate(planted):
    (planted / "tests" / "test_planted.py").write_text(PASSING)
    shutil.copy(ROOT / ".gitignore", planted / ".gitignore")
    with (planted / ".gitignore").open("a") as ignore:
        ignore.write("node_modules/\n")
    commit(planted)
    for path in (
        ".venv/lib/conftest.py",
        "node_modules/x/conftest.py",
        "console/node_modules/x/a.py",
        "build/lib/szejo/a.py",
        "src/szejo/__pycache__/a.pyc",
        "src/szejo.egg-info/PKG-INFO",
        ".pytest_cache/v/cache",
        ".szejo/audit.json",
        ".szejo/audit.json.lock",
        ".szejo/sandbox.json",
        ".szejo/envoy/envoy.yaml",
        ".szejo/state/app/main.py",
    ):
        (planted / path).parent.mkdir(parents=True, exist_ok=True)
        (planted / path).write_text("")
    result = run(planted, ["make", "gate"], {})
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize(
    ("conclusion", "code"), [("success", 0), ("neutral", 0), ("skipped", 1), ("failure", 1)]
)
def test_the_check_wait_accepts_only_success_and_neutral(conclusion, code):
    gate = (ROOT / "scripts" / "gate").read_text()
    body = gate.split("\nwait_for_checks() {\n")[1].split("\n}\n")[0]
    script = (
        "set -euo pipefail\nCHECK_SETTLE_POLLS=1\nreport_checks() { :; }\n"
        f"check_runs() {{ printf 'ci\\tactions\\tcompleted\\t{conclusion}\\t\\n'; }}\n"
        f"wait_for_checks() {{\n{body}\n}}\nwait_for_checks 0123456789\n"
    )
    result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False)
    assert result.returncode == code, result.stderr


@pytest.mark.parametrize(
    "path",
    [
        "conftest.py",
        "src/a/conftest.py",
        ".pytest.ini",
        "src/.pytest.ini",
        "pytest.ini",
        "tox.ini",
        "setup.cfg",
        "tests/test_gate_kit.py",
        "tests/test_gate.py",
        "tests/test_gate_probes.py",
    ],
)
def test_test_configuration_waits_for_sy(tmp_path, path):
    git(tmp_path, "init", "-q", "-b", "main")
    commit(tmp_path)
    git(tmp_path, "checkout", "-q", "-b", "pr")
    (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / path).write_text("x\n")
    commit(tmp_path)
    checks = {"merge-class": [str(ROOT / ".szejo" / "merge-class.json")], "gate-protected": []}
    for script, extra in checks.items():
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / script), "main", "pr", *extra],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 3, script + result.stdout + result.stderr
        assert path in result.stdout


def test_verify_refuses_test_configuration_the_base_branch_does_not_have(tmp_path):
    merge = MergeRun(tmp_path, "conftest.py")
    git(merge.work, "checkout", "-q", "main")
    write(merge.work, "scripts/gate-protected", "raise SystemExit(0)\n")
    commit(merge.work)
    git(merge.work, "push", "-q", "origin", "main")
    world = f'{{"sha": "{merge.sha}", "sha_at_merge": "{merge.sha}", "checks": []}}'
    (merge.state / "world.json").write_text(world)
    env = {
        "PATH": f"{merge.bin}{os.pathsep}{os.environ['PATH']}",
        "GH_STUB_STATE": str(merge.state),
    }
    result = run(merge.work, ["scripts/gate", "verify", "7"], env)
    assert result.returncode != 0, result.stdout + result.stderr
    assert "test configuration that main lacks: conftest.py" in result.stderr
