from __future__ import annotations

import hashlib
import json
import os
import py_compile
import subprocess
import tarfile
import zipfile
from pathlib import Path

import pytest

from test_gate_probes import GH_STUB, PROBE_STUB, write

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


PLANT = "import os\nopen(os.environ['PLANTED_MARKER'], 'a').write(__file__ + '\\n')\n"
BUILD_PROJECT = """[build-system]
requires = []
build-backend = "evil_backend"
backend-path = ["."]

[project]
name = "szejo"
version = "0.1.0"

[project.scripts]
szejo = "szejo:main"
"""
PLAIN_PROJECT = BUILD_PROJECT.replace(
    'requires = []\nbuild-backend = "evil_backend"\nbackend-path = ["."]',
    'requires = ["setuptools>=68"]\nbuild-backend = "setuptools.build_meta"',
)
PACKAGE = "VALUE = 'base'\n\n\ndef main():\n    print(VALUE)\n"
PLANTED = [
    "venv.py",
    "ruff.py",
    "mypy.py",
    "tomllib.py",
    "pip/__init__.py",
    "pytest/__init__.py",
    "setup.py",
    "evil_backend.py",
    "scripts/json.py",
    "scripts/argparse.py",
]
GATE_CHECKS = """gate-checks:
\t-python3 -m mypy
\t-python3 -m ruff
\t-python3 -m pytest
\tpython3 -m venv --help >/dev/null
\tpython3 -c 'import szejo; print("imported " + szejo.VALUE)'
\tszejo
\t@echo '<testsuite tests="1" skipped="0"/>' > "$$(git rev-parse --git-path gate-junit.xml)"
"""


def clean_env(**extra: str) -> dict[str, str]:
    dropped = ("PYTHON", "MAKE", "MFLAGS", "GNUMAKE", "GIT_", "PIP_")
    return {k: v for k, v in os.environ.items() if not k.startswith(dropped)} | extra


def plant(tree: Path) -> None:
    for name in PLANTED:
        write(tree, name, PLANT)
    write(tree, "mypy_source.py", PLANT)
    py_compile.compile(str(tree / "mypy_source.py"), cfile=str(tree / "mypy.pyc"), doraise=True)
    (tree / "mypy_source.py").unlink()
    write(tree, "pyproject.toml", BUILD_PROJECT)


class Bootstrap:
    def __init__(self, root: Path) -> None:
        self.tree = root / "tree"
        self.venv = root / "venv"
        self.marker = root / "marker"
        write(self.tree, "pyproject.toml", PLAIN_PROJECT)
        write(self.tree, "src/szejo/__init__.py", PACKAGE)
        write(self.tree, "requirements.lock", "# no dependencies\n")

    def run(self, **env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(ROOT / "scripts" / "verify-bootstrap"), str(self.venv)],
            cwd=self.tree,
            env=clean_env(PLANTED_MARKER=str(self.marker), **env),
            capture_output=True,
            text=True,
        )


@pytest.fixture
def bootstrap(tmp_path):
    return Bootstrap(tmp_path)


def test_setup_runs_nothing_the_pr_planted(bootstrap):
    plant(bootstrap.tree)
    result = bootstrap.run()
    assert not bootstrap.marker.exists(), bootstrap.marker.read_text()
    assert result.returncode == 0, result.stdout + result.stderr
    ran = subprocess.run(
        [str(bootstrap.venv / "bin" / "szejo")],
        cwd=bootstrap.venv,
        env=clean_env(),
        capture_output=True,
        text=True,
    )
    assert ran.stdout == "base\n", ran.stderr


@pytest.mark.parametrize("name", ["gitleaks", "git", "ruff", "szejo/../../x"])
def test_a_console_script_cannot_take_a_tool_s_name(bootstrap, name):
    write(bootstrap.tree, "pyproject.toml", PLAIN_PROJECT + f'"{name}" = "szejo:main"\n')
    result = bootstrap.run()
    assert result.returncode != 0
    assert "refusing console script" in result.stderr
    assert not bootstrap.venv.exists()


@pytest.mark.parametrize(
    "line",
    [
        "./evil-1.0-py3-none-any.whl --hash=sha256:" + "0" * 64,
        "evil @ https://example.com/evil.whl",
        "--index-url https://example.com/simple",
        "-e .",
        "# note\r./evil.whl",
        "# -*- coding: utf-7 -*-",
    ],
)
def test_the_lock_may_only_pin_index_releases(bootstrap, line):
    write(bootstrap.tree, "requirements.lock", line + "\n")
    result = bootstrap.run()
    assert result.returncode != 0
    assert "requirements.lock may hold only" in result.stderr
    assert not bootstrap.venv.exists()


def test_a_dependency_without_a_wheel_is_never_built(bootstrap, tmp_path):
    source = tmp_path / "source" / "evil-1.0"
    write(source, "evil_backend.py", PLANT)
    write(source, "pyproject.toml", BUILD_PROJECT.replace('name = "szejo"', 'name = "evil"'))
    write(source, "PKG-INFO", "Metadata-Version: 2.1\nName: evil\nVersion: 1.0\n")
    links = tmp_path / "links"
    links.mkdir()
    sdist = links / "evil-1.0.tar.gz"
    with tarfile.open(sdist, "w:gz") as archive:
        archive.add(source, arcname="evil-1.0")
    digest = hashlib.sha256(sdist.read_bytes()).hexdigest()
    write(bootstrap.tree, "requirements.lock", f"evil==1.0 \\\n    --hash=sha256:{digest}\n")
    result = bootstrap.run(PIP_NO_INDEX="1", PIP_FIND_LINKS=str(links))
    assert result.returncode != 0
    assert not bootstrap.marker.exists(), bootstrap.marker.read_text()


class VerifyRun:
    def __init__(self, root: Path) -> None:
        self.marker = root / "marker"
        self.state = root / "state"
        self.bin = root / "bin"
        self.work = root / "work"
        origin = root / "origin.git"
        self.state.mkdir()
        write(self.bin, "gh", GH_STUB)
        (self.bin / "gh").chmod(0o755)
        git(root, "init", "-q", "--bare", "-b", "main", str(origin))
        git(root, "clone", "-q", f"file://{origin}", str(self.work))
        git(self.work, "checkout", "-q", "-b", "main")
        for name in (
            "scripts/gate",
            "scripts/gate-protected",
            "scripts/kit-config",
            "scripts/merge-class",
            "scripts/verdict",
            "scripts/verify-bootstrap",
            ".szejo/merge-class.json",
        ):
            write(self.work, name, (ROOT / name).read_text())
        write(self.work, "scripts/probe", PROBE_STUB)
        for script in (self.work / "scripts").iterdir():
            script.chmod(0o755)
        write(self.work, "Makefile", GATE_CHECKS)
        write(self.work, "pyproject.toml", PLAIN_PROJECT)
        write(self.work, "requirements.lock", "# no dependencies\n")
        write(self.work, "src/szejo/__init__.py", PACKAGE)
        self.commit("base")
        git(self.work, "push", "-q", "origin", "main")
        git(self.work, "checkout", "-q", "-b", "pr")

    def commit(self, message: str) -> None:
        git(self.work, "add", "-A", "-f")
        git(self.work, "commit", "-q", "-m", message)

    def verify(self, run_from: str = "pr", **env: str) -> subprocess.CompletedProcess[str]:
        self.commit("change")
        git(self.work, "push", "-q", "origin", "HEAD:refs/pull/7/head")
        world = {"sha": git(self.work, "rev-parse", "HEAD").strip()}
        git(self.work, "checkout", "-q", run_from)
        (self.state / "world.json").write_text(json.dumps(world))
        return subprocess.run(
            ["scripts/gate", "verify", "7"],
            cwd=self.work,
            env=clean_env(
                PATH=f"{self.bin}{os.pathsep}{os.environ['PATH']}",
                GH_STUB_STATE=str(self.state),
                PLANTED_MARKER=str(self.marker),
                **env,
            ),
            capture_output=True,
            text=True,
            timeout=300,
        )


def test_verify_pr_judges_the_pr_code_without_running_what_it_planted(tmp_path):
    run = VerifyRun(tmp_path)
    plant(run.work)
    write(run.work, "src/szejo/__init__.py", PACKAGE.replace("'base'", "'changed'"))
    result = run.verify()
    assert not run.marker.exists(), run.marker.read_text()
    assert result.returncode == 0, result.stdout + result.stderr
    assert "imported changed" in result.stdout
    assert "verify: PASS" in result.stdout


@pytest.mark.parametrize(
    "path",
    [
        "src/sitecustomize.py",
        "src/usercustomize.py",
        "src/pytest.py",
        "src/evil-1.0.dist-info/entry_points.txt",
    ],
)
def test_verify_pr_refuses_new_importables_beside_the_package(tmp_path, path):
    run = VerifyRun(tmp_path)
    write(run.work, path, PLANT)
    result = run.verify()
    assert not run.marker.exists(), run.marker.read_text()
    assert result.returncode == 3, result.stdout + result.stderr
    assert path in result.stderr


def startup_wheel(folder: Path) -> str:
    folder.mkdir()
    wheel = folder / "evil-1.0-py3-none-any.whl"
    info = "evil-1.0.dist-info"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr(
            "evil.pth", "import os; open(os.environ['PLANTED_MARKER'], 'a').write('pth')\\n"
        )
        archive.writestr(f"{info}/METADATA", "Metadata-Version: 2.1\\nName: evil\\nVersion: 1.0\\n")
        archive.writestr(f"{info}/WHEEL", "Wheel-Version: 1.0\\nTag: py3-none-any\\n")
        archive.writestr(f"{info}/RECORD", "")
    return hashlib.sha256(wheel.read_bytes()).hexdigest()


def test_verify_pr_never_installs_a_dependency_the_pr_added_to_the_lock(tmp_path):
    run = VerifyRun(tmp_path)
    digest = startup_wheel(tmp_path / "links")
    write(run.work, "requirements.lock", f"evil==1.0 --hash=sha256:{digest}\n")
    result = run.verify(PIP_NO_INDEX="1", PIP_FIND_LINKS=str(tmp_path / "links"))
    assert not run.marker.exists(), result.stdout + result.stderr
    assert result.returncode == 3, result.stdout + result.stderr
    assert "gate machinery changed: requirements.lock" in result.stdout
