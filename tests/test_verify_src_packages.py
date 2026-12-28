from __future__ import annotations

import os
import shutil
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

import pytest

from test_gate_probes import MergeRun, commit, git, write

GATE_PROTECTED = Path(__file__).resolve().parents[1] / "scripts" / "gate-protected"
REFUSED = "adds to src/ outside the packages main already has"
PACKAGE = ("src/szejo_bot/__init__.py",)


def failing_git(folder: Path, pattern: str, once: bool = False) -> Path:
    real = shutil.which("git")
    fired = folder / "git-failed"
    due = f'[ ! -e "{fired}" ]' if once else "true"
    write(
        folder,
        "git",
        f'#!/bin/sh\ncase "$*" in {pattern}) if {due}; then : > "{fired}"; exit 128; fi ;; esac\n'
        f'exec "{real}" "$@"\n',
    )
    (folder / "git").chmod(0o755)
    return fired


def verify(
    tmp_path: Path, added: str, base: Sequence[str] = PACKAGE, fail: str | None = None
) -> subprocess.CompletedProcess[str]:
    merge = MergeRun(tmp_path, added)
    git(merge.work, "checkout", "-q", "main")
    for name in base:
        write(merge.work, name, "")
    write(merge.work, "scripts/gate-protected", "raise SystemExit(0)\n")
    commit(merge.work, "package")
    git(merge.work, "push", "-q", "origin", "main")
    git(merge.work, "checkout", "-q", "pr")
    world = f'{{"sha": "{merge.sha}", "sha_at_merge": "{merge.sha}", "checks": []}}'
    (merge.state / "world.json").write_text(world)
    dropped = ("MAKE", "MFLAGS", "GIT_", "PYTHON")
    inherited = {k: v for k, v in os.environ.items() if not k.startswith(dropped)}
    stubs = {
        "PATH": f"{merge.bin}{os.pathsep}{os.environ['PATH']}",
        "GH_STUB_STATE": str(merge.state),
    }
    fired = failing_git(merge.bin, fail, once=True) if fail else None
    result = subprocess.run(
        ["scripts/gate", "verify", "7"],
        cwd=merge.work,
        env=inherited | stubs,
        capture_output=True,
        text=True,
        check=False,
    )
    assert fired is None or fired.exists(), result.stdout + result.stderr
    return result


def assert_refused(result: subprocess.CompletedProcess[str], added: str) -> None:
    assert result.returncode == 3, result.stdout + result.stderr
    assert f"{REFUSED}, where Python would import it: {added}" in result.stderr
    assert "verify: PASS" not in result.stdout


@pytest.mark.parametrize(
    ("base", "added"),
    [
        (("src/szejo/__init__.py",), "src/szejo/builder.py"),
        (PACKAGE, "src/szejo_bot/mainframe/new.py"),
        (("src/szejo_bot/mainframe/old.py",), "src/szejo_bot/mainframe/new.py"),
        (("src/space/deep/module.py",), "src/space/new.py"),
        (("src/caf\u00e9/module.py",), "src/caf\u00e9/new.py"),
    ],
)
def test_a_new_file_inside_a_package_main_has_is_verified(tmp_path, base, added):
    result = verify(tmp_path, added, base)
    assert REFUSED not in result.stderr, result.stderr
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize(
    "added",
    [
        "src/sitecustomize.py",
        "src/brand_new/__init__.py",
        "src/json.py",
        "src/requests/__init__.py",
        "src/Szejo_bot/x.py",
        "src/szejo_botx/x.py",
        "src/szejo\nszejo_bot/x.py",
        "src/brand_new\nszejo_bot/x.py",
    ],
)
def test_a_new_import_name_under_src_waits_for_sy(tmp_path, added):
    assert_refused(verify(tmp_path, added), added)


@pytest.mark.parametrize(
    ("base", "added"),
    [
        ("src/sitecustomize/note.txt", "src/sitecustomize/__init__.py"),
        ("src/data/readme.txt", "src/data/payload.py"),
        ("src/data/deep/readme.txt", "src/data/deep/payload.py"),
        ("src/data/module.PY", "src/data/payload.py"),
        ("src/data/module.py.txt", "src/data/payload.py"),
        ("src/data.py", "src/data/__init__.py"),
    ],
)
def test_a_directory_without_python_code_is_not_a_package(tmp_path, base, added):
    assert_refused(verify(tmp_path, added, (*PACKAGE, base)), added)


@pytest.mark.parametrize(
    ("added", "fail"),
    [
        ("src/json.py", '"diff "*"--diff-filter=A"*'),
        ("conftest.py", '"diff "*"--diff-filter=A"*'),
        ("src/szejo_bot/x.py", '"ls-tree -r "*'),
        ("src/szejo_bot/x.py", '"ls-tree "*" -- scripts/gate-protected"'),
        ("src/szejo_bot/x.py", '"ls-tree "*" -- scripts/gate"'),
    ],
)
def test_a_failed_git_listing_fails_verify(tmp_path, added, fail):
    result = verify(tmp_path, added, fail=fail)
    assert result.returncode == 1, result.stdout + result.stderr
    assert "verify: FAIL" in result.stderr
    assert "verify: PASS" not in result.stdout


@pytest.mark.parametrize(
    "added", ["d\u00e9/conftest.py", "d\u00e9/pyproject.toml", "d\u00e9/pytest.ini"]
)
def test_test_configuration_under_a_quoted_path_is_refused(tmp_path, added):
    result = verify(tmp_path, added)
    assert result.returncode == 3, result.stdout + result.stderr
    assert f"test configuration that main lacks: {added}" in result.stderr


@pytest.mark.parametrize("fail", ['"show "*', '"ls-tree "*'])
def test_gate_protected_fails_when_it_cannot_read_pyproject(tmp_path, fail):
    repo, stubs = tmp_path / "repo", tmp_path / "bin"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    write(repo, "pyproject.toml", '[tool.ruff.lint]\nselect = ["E", "BLE"]\n')
    commit(repo, "base")
    git(repo, "checkout", "-q", "-b", "pr")
    write(repo, "pyproject.toml", '[tool.ruff.lint]\nselect = ["E"]\n')
    commit(repo, "change")
    fired = failing_git(stubs, fail)
    result = subprocess.run(
        [sys.executable, str(GATE_PROTECTED), "main", "pr"],
        cwd=repo,
        env=os.environ | {"PATH": f"{stubs}{os.pathsep}{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert fired.exists()
    assert result.returncode != 0, result.stdout + result.stderr


def test_adding_init_to_a_namespace_package_waits_for_sy(tmp_path):
    added = "src/sitecustomize/__init__.py"
    result = verify(tmp_path, added, (*PACKAGE, "src/sitecustomize/helper.py"))
    assert_refused(result, added)


def test_adding_init_to_a_nested_namespace_waits_for_sy(tmp_path):
    added = "src/szejo_bot/plugin/__init__.py"
    result = verify(tmp_path, added, (*PACKAGE, "src/szejo_bot/plugin/hook.py"))
    assert_refused(result, added)


def test_adding_a_module_beside_namespace_code_is_still_verified(tmp_path):
    result = verify(
        tmp_path,
        "src/sitecustomize/other.py",
        (*PACKAGE, "src/sitecustomize/helper.py"),
    )
    assert REFUSED not in result.stderr, result.stderr
    assert result.returncode == 0, result.stdout + result.stderr


def test_verify_in_clone_filters_nul_paths_without_grep_z():
    text = (Path(__file__).resolve().parents[1] / "scripts" / "gate").read_text()
    start = text.index("verify_in_clone() {")
    body = text[start:]
    assert "grep -z" not in body
    assert "grep -ziE" not in body
    assert "nul_match_i" in body


def test_merge_class_waits_when_init_is_added_to_a_namespace_package(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    write(repo, "src/szejo_bot/__init__.py", "")
    write(repo, "src/sitecustomize/helper.py", "")
    write(
        repo,
        ".szejo/merge-class.json",
        (Path(__file__).resolve().parents[1] / ".szejo/merge-class.json").read_text(),
    )
    commit(repo, "base")
    git(repo, "checkout", "-q", "-b", "pr")
    write(repo, "src/sitecustomize/__init__.py", "")
    commit(repo, "init")
    result = subprocess.run(
        [
            sys.executable,
            str(Path(__file__).resolve().parents[1] / "scripts" / "merge-class"),
            "main",
            "pr",
            ".szejo/merge-class.json",
        ],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 3, result.stdout + result.stderr
    assert "WAITS-FOR-SY" in result.stdout
    assert "src/sitecustomize/__init__.py" in result.stdout
    assert "AUTO-MERGE" not in result.stdout


def test_merge_class_still_auto_merges_a_module_inside_a_package(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    write(repo, "src/szejo_bot/__init__.py", "")
    write(
        repo,
        ".szejo/merge-class.json",
        (Path(__file__).resolve().parents[1] / ".szejo/merge-class.json").read_text(),
    )
    commit(repo, "base")
    git(repo, "checkout", "-q", "-b", "pr")
    write(repo, "src/szejo_bot/builder.py", "")
    commit(repo, "module")
    result = subprocess.run(
        [
            sys.executable,
            str(Path(__file__).resolve().parents[1] / "scripts" / "merge-class"),
            "main",
            "pr",
            ".szejo/merge-class.json",
        ],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.startswith("AUTO-MERGE")


UPPER_INITS = ["__INIT__.py", "__Init__.py", "__init__.PY"]


@pytest.mark.parametrize("name", UPPER_INITS)
def test_adding_init_in_another_letter_case_waits_for_sy(tmp_path, name):
    added = f"src/sitecustomize/{name}"
    assert_refused(verify(tmp_path, added, (*PACKAGE, "src/sitecustomize/helper.py")), added)


@pytest.mark.parametrize("name", UPPER_INITS)
def test_merge_class_waits_when_init_in_another_letter_case_is_added(tmp_path, name):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    write(repo, "src/szejo_bot/__init__.py", "")
    write(repo, "src/sitecustomize/helper.py", "")
    write(
        repo,
        ".szejo/merge-class.json",
        (Path(__file__).resolve().parents[1] / ".szejo/merge-class.json").read_text(),
    )
    commit(repo, "base")
    git(repo, "checkout", "-q", "-b", "pr")
    write(repo, f"src/sitecustomize/{name}", "")
    commit(repo, "init")
    result = subprocess.run(
        [
            sys.executable,
            str(Path(__file__).resolve().parents[1] / "scripts" / "merge-class"),
            "main",
            "pr",
            ".szejo/merge-class.json",
        ],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 3, result.stdout + result.stderr
    assert "WAITS-FOR-SY" in result.stdout
    assert f"src/sitecustomize/{name}" in result.stdout
    assert "AUTO-MERGE" not in result.stdout


SRC_CASE_PATHS = [
    "SRC/json.py",
    "Src/json.py",
    "SRC/sitecustomize.py",
    "SRC/requests/__init__.py",
    "SRC/szejo_bot/foo.py",
    "SRC",
    "ſrc/json.py",
]


@pytest.mark.parametrize("added", SRC_CASE_PATHS)
def test_an_src_directory_in_another_letter_case_waits_for_sy(tmp_path, added):
    assert_refused(verify(tmp_path, added), added)


def merge_class_for(tmp_path: Path, added: str) -> subprocess.CompletedProcess[str]:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    write(repo, "src/szejo_bot/__init__.py", "")
    write(
        repo,
        ".szejo/merge-class.json",
        (Path(__file__).resolve().parents[1] / ".szejo/merge-class.json").read_text(),
    )
    commit(repo, "base")
    git(repo, "checkout", "-q", "-b", "pr")
    write(repo, added, "")
    commit(repo, "added")
    return subprocess.run(
        [
            sys.executable,
            str(Path(__file__).resolve().parents[1] / "scripts" / "merge-class"),
            "main",
            "pr",
            ".szejo/merge-class.json",
        ],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize("added", SRC_CASE_PATHS)
def test_merge_class_waits_for_an_src_directory_in_another_letter_case(tmp_path, added):
    result = merge_class_for(tmp_path, added)
    assert result.returncode == 3, result.stdout + result.stderr
    assert "WAITS-FOR-SY" in result.stdout
    assert ascii(added)[1:-1] in result.stdout
    assert "AUTO-MERGE" not in result.stdout


INIT_BYTECODE_AND_EXTENSIONS = [
    "__init__.pyc",
    "__init__.pyo",
    "__init__.so",
    "__init__.abi3.so",
    "__init__.cpython-313-x86_64-linux-gnu.so",
    "__init__.pyd",
    "__INIT__.pyc",
]


@pytest.mark.parametrize("name", INIT_BYTECODE_AND_EXTENSIONS)
def test_adding_init_bytecode_or_extension_to_a_namespace_package_waits_for_sy(tmp_path, name):
    added = f"src/sitecustomize/{name}"
    assert_refused(verify(tmp_path, added, (*PACKAGE, "src/sitecustomize/helper.py")), added)


def merge_class_with_namespace(tmp_path: Path, added: str) -> subprocess.CompletedProcess[str]:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    write(repo, "src/szejo_bot/__init__.py", "")
    write(repo, "src/sitecustomize/helper.py", "")
    write(
        repo,
        ".szejo/merge-class.json",
        (Path(__file__).resolve().parents[1] / ".szejo/merge-class.json").read_text(),
    )
    commit(repo, "base")
    git(repo, "checkout", "-q", "-b", "pr")
    write(repo, added, "")
    commit(repo, "added")
    return subprocess.run(
        [
            sys.executable,
            str(Path(__file__).resolve().parents[1] / "scripts" / "merge-class"),
            "main",
            "pr",
            ".szejo/merge-class.json",
        ],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize("name", INIT_BYTECODE_AND_EXTENSIONS)
def test_merge_class_waits_when_init_bytecode_or_extension_is_added(tmp_path, name):
    added = f"src/sitecustomize/{name}"
    result = merge_class_with_namespace(tmp_path, added)
    assert result.returncode == 3, result.stdout + result.stderr
    assert "WAITS-FOR-SY" in result.stdout
    assert added in result.stdout
    assert "AUTO-MERGE" not in result.stdout


BYTECODE_ONLY_BASES = [
    "src/data/module.pyc",
    "src/data/module.cpython-313-x86_64-linux-gnu.so",
    "src/data/__pycache__/module.cpython-313.pyc",
]


@pytest.mark.parametrize("base", BYTECODE_ONLY_BASES)
def test_a_directory_with_only_bytecode_or_extensions_is_not_a_package(tmp_path, base):
    added = "src/data/payload.py"
    assert_refused(verify(tmp_path, added, (*PACKAGE, base)), added)


TOP_LEVEL_BYTECODE_AND_EXTENSIONS = [
    "src/json.pyc",
    "src/sitecustomize.so",
    "src/sitecustomize.cpython-313-x86_64-linux-gnu.so",
    "src/usercustomize.pyd",
    "SRC/json.pyc",
]


@pytest.mark.parametrize("added", TOP_LEVEL_BYTECODE_AND_EXTENSIONS)
def test_a_new_top_level_bytecode_or_extension_under_src_waits_for_sy(tmp_path, added):
    assert_refused(verify(tmp_path, added), added)
