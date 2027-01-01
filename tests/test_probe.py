from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from importlib.machinery import SourceFileLoader
from pathlib import Path
from typing import Any

import pytest

from test_gate_probes import commit, git, write

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "probe"
GUARD = "def allowed(user):\n    return user == 'sy'\n"
TEST = (
    "from guard import allowed\n\n\n"
    "def test_only_sy():\n    assert allowed('sy')\n    assert not allowed('x')\n"
)
PYTEST = "{python} -m pytest -q -p no:cacheprovider tests/test_guard.py"


def probe(name: str, old: str, new: str, test: str = PYTEST, file: str = "guard.py") -> Any:
    return {"name": name, "edits": [{"file": file, "old": old, "new": new}], "test": test}


CAUGHT = probe("anyone is allowed", "return user == 'sy'", "return True")
SURVIVOR = probe("nobody checks spacing", "def allowed(user):", "def allowed( user ):")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    folder = tmp_path / "repo"
    folder.mkdir()
    git(folder, "init", "-q", "-b", "main")
    write(folder, "guard.py", GUARD)
    write(folder, "other.py", "X = 1\n")
    write(folder, "tests/test_guard.py", TEST)
    write(folder, "conftest.py", "")
    publish(folder, [CAUGHT])
    git(folder, "branch", "base")
    return folder


def publish(repo: Path, probes: list[Any], full_on: tuple[str, ...] = ("Makefile",)) -> None:
    write(repo, "probes.json", json.dumps({"full_on": list(full_on), "probes": probes}))
    commit(repo, "probes")


def run(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args], cwd=repo, capture_output=True, text=True, check=False
    )


def counts(repo: Path, *args: str) -> tuple[int, dict[str, int], str]:
    path = repo.parent / "report.json"
    path.unlink(missing_ok=True)
    result = run(repo, *args, "--report", str(path))
    assert path.exists(), result.stdout + result.stderr
    return result.returncode, json.loads(path.read_text()), result.stdout


def test_a_planted_defect_a_test_notices_is_caught(repo: Path) -> None:
    code, report, output = counts(repo, "--all")
    assert code == 0, output
    assert report == {"scope": "all", "total": 1, "caught": 1, "survived": 0, "stale": 0}
    assert "1 probes, 0 survived, 0 stale" in output
    assert git(repo, "status", "--porcelain") == ""
    assert git(repo, "worktree", "list").count("\n") == 0


def test_a_survived_probe_fails(repo: Path) -> None:
    publish(repo, [CAUGHT, SURVIVOR])
    code, report, output = counts(repo, "--all")
    assert code == 1, output
    assert report == {"scope": "all", "total": 2, "caught": 1, "survived": 1, "stale": 0}
    assert "SURVIVED nobody checks spacing" in output


@pytest.mark.parametrize(
    "entry",
    [
        probe("the text is gone", "return user == 'nobody'", "return True"),
        probe("the text is there twice", "user", "person"),
        probe("the edit changes nothing", "return user", "return user"),
        probe("the edit breaks collection", "def allowed(user):", "def allowed(user:"),
        probe("the test file is missing", "== 'sy'", "== 'x'", PYTEST + " tests/no.py"),
        probe("the test selects nothing", "== 'sy'", "== 'x'", PYTEST + " -k nothing"),
        probe("the file is missing", "a", "b", file="absent.py"),
    ],
    ids=lambda entry: entry["name"],
)
def test_a_probe_that_proves_nothing_is_stale(repo: Path, entry: Any) -> None:
    publish(repo, [entry])
    code, report, output = counts(repo, "--all")
    assert code == 1, output
    assert report["stale"] == 1 and report["caught"] == 0


def test_a_test_that_already_fails_proves_nothing(repo: Path) -> None:
    write(repo, "guard.py", "def allowed(user):\n    return user == 'x'\n")
    publish(repo, [probe("broken before", "== 'x'", "== 'y'")])
    code, report, output = counts(repo, "--all")
    assert code == 1 and report["stale"] == 1, output
    assert "fails before any edit" in output


@pytest.mark.parametrize(
    ("changed", "total"),
    [
        ("guard.py", 1),
        (None, 2),
        ("tests/test_guard.py", 2),
        ("other.py", 2),
        ("Makefile", 2),
        ("probes.json", 2),
        ("scripts/probe", 2),
    ],
)
def test_only_the_probes_for_touched_files_run(repo: Path, changed: str | None, total: int) -> None:
    second = probe("x stays one", "X = 1", "X = 2", "grep -qx 'X = 1' third.py", "third.py")
    write(repo, "third.py", "X = 1\n")
    publish(repo, [CAUGHT, second])
    git(repo, "branch", "--force", "base")
    if changed:
        path = repo / changed
        path.parent.mkdir(parents=True, exist_ok=True)
        text = path.read_text() if path.exists() else ""
        path.write_text(text + "\n")
        commit(repo, "change")
    code, report, output = counts(repo, "--base", "base")
    assert code == 0, output
    assert report["total"] == total, output


@pytest.mark.parametrize(
    "text",
    [
        "not json",
        '{"probes": []}',
        '{"full_on": [], "probes": []}',
        '{"full_on": [], "probes": [{"name": "x"}]}',
        json.dumps({"full_on": [], "probes": [CAUGHT, CAUGHT]}),
    ],
)
def test_an_unusable_probe_list_fails(repo: Path, text: str) -> None:
    write(repo, "probes.json", text)
    result = run(repo, "--all")
    assert result.returncode == 2, result.stdout + result.stderr


def test_a_test_named_by_node_id_is_watched(repo: Path) -> None:
    publish(repo, [probe("anyone", "== 'sy'", "!= ''", PYTEST + "::test_only_sy")])
    git(repo, "branch", "--force", "base")
    write(repo, "tests/test_guard.py", TEST + "\n")
    commit(repo, "change")
    code, report, output = counts(repo, "--base", "base")
    assert code == 0 and report["caught"] == 1, output


def test_a_diff_that_matches_no_probe_runs_them_all(repo: Path) -> None:
    write(repo, "other.py", "X = 2\n")
    commit(repo, "change")
    code, report, output = counts(repo, "--base", "base")
    assert code == 0, output
    assert report == {"scope": "base", "total": 1, "caught": 1, "survived": 0, "stale": 0}


def load_probe_script() -> Any:
    loader = SourceFileLoader("probe_script", str(SCRIPT))
    spec = importlib.util.spec_from_loader("probe_script", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def test_running_zero_probes_is_refused(repo: Path) -> None:
    script = load_probe_script()
    with pytest.raises(script.ProbeError, match="nothing is proven"):
        script.run_all(repo, [])


@pytest.mark.parametrize("args", [["--all"], ["--base", "base"], ["--only", "anyone"]])
def test_an_empty_probe_list_never_passes(repo: Path, args: list[str]) -> None:
    publish(repo, [])
    result = run(repo, *args)
    assert result.returncode == 2, result.stdout + result.stderr
    assert "non-empty probes list" in result.stderr


KIT_PATHS = (
    "scripts/kit-sync",
    "scripts/kit.manifest",
    "scripts/verify-bootstrap",
    "scripts/verify-smoke",
    "scripts/mypy-ratchet",
    "scripts/edit-check",
    "scripts/live-bot",
    "scripts/cloud-docker-build",
    "scripts/cloud-setup",
    "scripts/gate",
    "scripts/verdict",
    "tests/test_anything.py",
    "tests/deep/er/fixture.json",
    ".szejo/install.sh",
    ".szejo/verify/szb",
    ".szejo/verify/features/new.md",
    ".github/workflows/ci.yml",
    "probes.json",
)


def gate_protected_paths() -> list[str]:
    loader = SourceFileLoader("gate_protected", str(ROOT / "scripts" / "gate-protected"))
    spec = importlib.util.spec_from_loader("gate_protected", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return [
        *module.PROTECTED_FILES,
        *(f"{prefix}deep/file" for prefix in module.PROTECTED_PREFIXES),
        *(f"sub/{name}" for name in module.PROTECTED_NAMES | module.MAKEFILE_NAMES),
    ]


def test_every_kit_and_gate_path_runs_every_probe() -> None:
    script = load_probe_script()
    probes, full_on = script.load(ROOT)
    narrow = [
        entry
        for entry in probes
        if script.watched(entry) == {"src/szejo/auth.py", "tests/test_auth.py"}
    ]
    assert narrow and len(narrow) < len(probes)
    assert len(script.select(probes, full_on, ["src/szejo/auth.py"])) < len(probes)
    for path in [*KIT_PATHS, *gate_protected_paths()]:
        changed = ["src/szejo/auth.py", path]
        assert script.select(probes, full_on, changed) == probes, path


@pytest.mark.parametrize(
    "path",
    ["tests/foo.test.ts", "atlas-ui/tests/foo.test.ts", "packages/ui/tests/deep/fixture.json"],
)
def test_a_test_change_at_any_depth_runs_every_probe(path: str) -> None:
    script = load_probe_script()
    narrow = probe("narrow", "a", "b", file="guard.py")
    wide = probe("wide", "a", "b", file="other.py")
    assert script.select([narrow, wide], [], ["guard.py"]) == [narrow]
    assert script.select([narrow, wide], [], ["guard.py", path]) == [narrow, wide]


@pytest.mark.parametrize("path", ["Tests/test_auth.py", "atlas-ui/Tests/foo.test.ts"])
def test_a_test_folder_in_any_case_runs_every_probe(path: str) -> None:
    script = load_probe_script()
    probes, full_on = script.load(ROOT)
    source = "src/szejo/auth.py"
    assert len(script.select(probes, full_on, [source])) < len(probes)
    assert script.select(probes, full_on, [source, path]) == probes


def test_a_nested_test_named_by_the_command_is_watched() -> None:
    script = load_probe_script()
    entry = probe("ui", "a", "b", "npx vitest run atlas-ui/tests/foo.test.ts::renders")
    assert script.watched(entry) == {"guard.py", "atlas-ui/tests/foo.test.ts"}


def test_a_missing_base_fails(repo: Path) -> None:
    assert run(repo, "--base", "origin/nothing").returncode == 2


def test_every_probe_in_this_repo_still_applies() -> None:
    probes = json.loads((ROOT / "probes.json").read_text())["probes"]
    for entry in probes:
        for edit in entry["edits"]:
            found = (ROOT / edit["file"]).read_text().count(edit["old"])
            assert found == 1, f"{entry['name']}: {edit['file']} has the text {found} times"
            assert edit["old"] != edit["new"], entry["name"]


def test_a_survived_probe_stops_the_remaining_probes(repo: Path) -> None:
    publish(repo, [SURVIVOR, CAUGHT])
    code, report, output = counts(repo, "--all")
    assert code == 1, output
    assert report == {"scope": "all", "total": 2, "caught": 0, "survived": 1, "stale": 1}
    assert "SURVIVED nobody checks spacing" in output
    assert "anyone is allowed" not in output


def test_a_stale_probe_stops_the_remaining_probes(repo: Path) -> None:
    stale = probe("the text is gone", "return user == 'nobody'", "return True")
    publish(repo, [stale, CAUGHT])
    code, report, output = counts(repo, "--all")
    assert code == 1, output
    assert report == {"scope": "all", "total": 2, "caught": 0, "survived": 0, "stale": 2}
    assert "STALE" in output
    assert "anyone is allowed" not in output


@pytest.mark.parametrize(
    "command",
    [
        "{python} -m pytest -q -x -p no:cacheprovider",
        "pytest -q -x -p no:cacheprovider",
        "{python} -m pytest -q -x -p no:cacheprovider tests/",
        "{python} -m pytest -q -x -p no:cacheprovider tests",
        "{python} -m pytest -q -x -p no:cacheprovider -c pyproject.toml",
        "{python} -m pytest -q -x -p no:cacheprovider -k",
        "npx vitest run",
        "npm test",
    ],
)
def test_an_untargeted_probe_is_refused(repo: Path, command: str) -> None:
    publish(repo, [probe("whole suite", "return user == 'sy'", "return True", command)])
    result = run(repo, "--all")
    assert result.returncode == 2, result.stdout + result.stderr
    assert "must target a specific test file or -k selector" in result.stderr


@pytest.mark.parametrize(
    "command",
    [
        PYTEST,
        PYTEST + "::test_only_sy",
        "{python} -m pytest -q -x -p no:cacheprovider -k only_sy",
        "{python} -m pytest -q -x -p no:cacheprovider -k 'Conftest and tracked'",
        "npx vitest run atlas-ui/tests/foo.test.ts::renders",
        "node --test tests/foo.test.mjs",
        "grep -qx 'X = 1' third.py",
    ],
)
def test_targeted_probes_are_accepted(command: str) -> None:
    script = load_probe_script()
    assert script.is_targeted(command)


def verdict_for(repo: Path, report: Path, out: Path) -> subprocess.CompletedProcess[str]:
    junit = repo.parent / "junit.xml"
    junit.write_text('<testsuite tests="1" skipped="0"></testsuite>')
    git(repo, "remote", "add", "origin", "https://github.com/octo/demo.git")
    return subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "verdict"),
            "write",
            "--out",
            str(out),
            "--base",
            "base",
            "--junit",
            str(junit),
            "--probes",
            str(report),
            "--merge-class",
            "auto-mergeable",
            "--step",
            "gate-checks=passed",
            "--step",
            "secrets=passed",
            "--step",
            "probes=failed",
        ],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )


def test_an_early_stop_still_writes_a_failed_verdict(repo: Path) -> None:
    publish(repo, [SURVIVOR, CAUGHT])
    report = repo.parent / "report.json"
    result = run(repo, "--all", "--report", str(report))
    assert result.returncode == 1, result.stdout + result.stderr
    assert json.loads(report.read_text()) == {
        "scope": "all",
        "total": 2,
        "caught": 0,
        "survived": 1,
        "stale": 1,
    }
    out = repo.parent / "verdict.json"
    written = verdict_for(repo, report, out)
    assert written.returncode == 0, written.stdout + result.stderr
    assert json.loads(out.read_text())["verdict"] == "FAILED"


def test_an_early_stale_stop_still_writes_a_failed_verdict(repo: Path) -> None:
    stale = probe("the text is gone", "return user == 'nobody'", "return True")
    publish(repo, [stale, CAUGHT])
    report = repo.parent / "report.json"
    result = run(repo, "--all", "--report", str(report))
    assert result.returncode == 1, result.stdout + result.stderr
    assert json.loads(report.read_text()) == {
        "scope": "all",
        "total": 2,
        "caught": 0,
        "survived": 0,
        "stale": 2,
    }
    out = repo.parent / "verdict.json"
    written = verdict_for(repo, report, out)
    assert written.returncode == 0, written.stdout + written.stderr
    assert json.loads(out.read_text())["verdict"] == "FAILED"


def test_a_partial_report_never_passes(repo: Path) -> None:
    report = repo.parent / "report.json"
    report.write_text(
        json.dumps({"scope": "all", "total": 3, "caught": 1, "survived": 0, "stale": 0})
    )
    out = repo.parent / "verdict.json"
    written = verdict_for(repo, report, out)
    assert written.returncode == 1, written.stdout + written.stderr
    assert "probes.total is not caught + survived + stale" in written.stderr
    assert not out.exists()


def test_a_caught_prefix_does_not_stop_the_run(repo: Path) -> None:
    publish(repo, [CAUGHT, SURVIVOR])
    code, report, output = counts(repo, "--all")
    assert code == 1, output
    assert report == {"scope": "all", "total": 2, "caught": 1, "survived": 1, "stale": 0}


UNTARGETED = [
    "{python} -m pytest -q -p no:cacheprovider -k '   '",
    "{python} -m pytest -q -p no:cacheprovider -k=",
    "{python} -m pytest -q -p no:cacheprovider -k=",
    "{python} -m pytest -q -p no:cacheprovider -t ''",
    "{python} -m pytest -q -p no:cacheprovider --testNamePattern=",
    "{python} -m pytest -q -p no:cacheprovider --testNamePattern ' '",
    "{python} -m pytest -q -p no:cacheprovider --ignore tests/test_probe.py",
    "{python} -m pytest -q -p no:cacheprovider --ignore=tests/test_probe.py",
    "{python} -m pytest -q -p no:cacheprovider --deselect tests/test_probe.py",
    "{python} -m pytest -q -p no:cacheprovider --deselect=tests/test_probe.py",
    "{python} -m pytest -q -p no:cacheprovider > out.txt",
    "{python} -m pytest -q -p no:cacheprovider >out.py",
    "{python} -m pytest -q -p no:cacheprovider >> out.py",
    "{python} -m pytest -q -p no:cacheprovider 2> err.py",
    "{python} -m pytest -q -p no:cacheprovider < in.py",
    "{python} -m pytest -q -p no:cacheprovider --log-file out.txt",
    "{python} -m pytest -q -p no:cacheprovider --log-file tests/a.py",
    "{python} -m pytest -q -p no:cacheprovider --log-file=tests/a.py",
    "{python} -m pytest -q -p no:cacheprovider --junitxml tests/a.py",
    "{python} -m pytest -q -p no:cacheprovider --rootdir tests/a.py",
    "{python} -m pytest -q -p no:cacheprovider --confcutdir tests/a.py",
    "{python} -m pytest -q -p no:cacheprovider --basetemp tests/a.py",
    "{python} -m pytest -q -p no:cacheprovider --cov-config tests/a.py",
    "{python} -m pytest -q -p no:cacheprovider --resultlog tests/a.py",
    "{python} -m pytest -q -p no:cacheprovider --html tests/a.py",
    "{python} -m pytest -q -p no:cacheprovider && echo tests/test_a.py",
    "{python} -m pytest -q -p no:cacheprovider || echo tests/test_a.py",
    "{python} -m pytest -q -p no:cacheprovider ; echo tests/test_a.py",
    "{python} -m pytest -q -p no:cacheprovider | tee tests/test_a.py",
    "{python} -m pytest -q -p no:cacheprovider `echo tests/test_a.py`",
    "{python} -m pytest -q -p no:cacheprovider $(echo tests/test_a.py)",
    "{python} -m pytest -q -p no:cacheprovider\necho tests/test_a.py",
    "{python} -m pytest -q -p no:cacheprovider -tb=short",
]


TARGETED = [
    "{python} -m pytest -q -p no:cacheprovider -konly_sy",
    "{python} -m pytest -q -p no:cacheprovider -k=only_sy",
    "{python} -m pytest -q -p no:cacheprovider --testNamePattern=only_sy",
    "{python} -m pytest -q -p no:cacheprovider tests/test_guard.py > out.txt",
    "{python} -m pytest -q -p no:cacheprovider tests/test_guard.py 2>&1",
    "{python} -B tests/test_gate_kit.py Guards.test_pins_refuse_a_changed_probe_list",
    "npm ci --silent --prefer-offline --no-audit --no-fund && node --test src/core.test.ts",
    "npm ci --silent && node checks/test.ts src/adapters/scan.test.ts",
]


@pytest.mark.parametrize("command", UNTARGETED)
def test_a_disguised_whole_suite_probe_is_refused(repo: Path, command: str) -> None:
    publish(repo, [probe("whole suite", "return user == 'sy'", "return True", command)])
    result = run(repo, "--all")
    assert result.returncode == 2, result.stdout + result.stderr
    assert "must target a specific test file or -k selector" in result.stderr


@pytest.mark.parametrize("command", TARGETED)
def test_a_real_target_is_still_accepted(command: str) -> None:
    assert load_probe_script().is_targeted(command)


def test_every_probe_in_this_repo_is_targeted() -> None:
    script = load_probe_script()
    probes, _ = script.load(ROOT)
    assert probes


BOOLEAN_FLAG_BYPASSES = [
    "pytest --pdb --log-file tests/test_probe.py",
    "pytest -qx --ignore tests/test_probe.py",
    "{python} -m pytest --pdb --log-file tests/test_probe.py",
    "{python} -m pytest -qx --deselect tests/test_probe.py",
    "pytest -rf --junitxml tests/a.py",
    "pytest --pdb --html tests/a.py",
]

CHAIN_BYPASSES = [
    "grep -q x guard.py && pytest",
    "{python} guard.py && pytest",
    "pytest && pytest tests/test_a.py",
    "pytest tests/test_a.py && pytest",
    "{python} -m pytest tests/test_a.py && {python} -m pytest -q -p no:cacheprovider",
    "grep -qx 'X = 1' third.py && {python} -m pytest -q",
]

FLAGGED_TARGETS = [
    "pytest -qx tests/test_guard.py",
    "pytest -rf tests/test_guard.py",
    "pytest --pdb tests/test_guard.py",
    "{python} -m pytest -qx -p no:cacheprovider tests/test_guard.py",
    "pytest --pdb --maxfail 2 > out.txt tests/test_guard.py",
    "pytest --maxfail 2 > out.txt tests/test_guard.py",
    "pytest --maxfail 2 >out.txt tests/test_guard.py",
    "pytest --maxfail 2 >> out.txt tests/test_guard.py",
    "pytest --maxfail 2 2> err.txt tests/test_guard.py",
    "pytest --durations 10 > out.txt tests/test_guard.py",
    "pytest tests/test_guard.py && pytest tests/test_other.py",
    "npm ci --silent && node --test src/core.test.ts && node --test src/other.test.ts",
]


@pytest.mark.parametrize("command", BOOLEAN_FLAG_BYPASSES + CHAIN_BYPASSES)
def test_a_boolean_flag_or_chain_cannot_disguise_the_whole_suite(command: str) -> None:
    assert not load_probe_script().is_targeted(command)


@pytest.mark.parametrize("command", FLAGGED_TARGETS)
def test_a_target_after_a_flag_or_a_spaced_number_is_accepted(command: str) -> None:
    assert load_probe_script().is_targeted(command)


def test_a_spaced_number_before_a_redirect_stays_an_argument() -> None:
    script = load_probe_script()
    assert script.shell_tokens("pytest --maxfail 2 > out.txt x") == [
        "pytest",
        "--maxfail",
        "2",
        "x",
    ]


UNKNOWN_OPTION_BYPASSES = [
    "pytest --doctest-glob tests/*.py",
    "pytest --junit-prefix tests/x.py",
    "pytest --junitprefix tests/x.py",
    "pytest --debug tests/x.py",
    "pytest --log-disable tests/x.py",
    "{python} -m pytest -q -p no:cacheprovider --doctest-glob tests/*.py",
    "pytest tests/test_guard.py --doctest-glob tests/*.py",
    "pytest --doctest-glob=tests/*.py",
    "pytest -Z tests/test_guard.py",
    "pytest -qZ tests/test_guard.py",
]

FD_REDIRECT_BYPASSES = [
    "pytest --ignore 2>&1 tests/test_probe.py",
    "pytest --deselect 2>&1 tests/test_probe.py",
    "pytest --ignore 2>err.txt tests/test_probe.py",
    "pytest --deselect 2>>err.txt tests/test_probe.py",
    "pytest --log-file 1>/dev/null tests/test_probe.py",
    "{python} -m pytest -q --ignore 2>&1 tests/test_probe.py",
]

FD_REDIRECT_TARGETS = [
    "pytest --maxfail 2 > out.txt tests/test_guard.py",
    "pytest tests/test_guard.py 2>&1",
    "pytest tests/test_guard.py 2>err.txt",
    "pytest 2>&1 tests/test_guard.py",
    "pytest tests/test_guard.py &> out.txt",
    "{python} -m pytest -q -p no:cacheprovider tests/test_guard.py 2>&1",
]

CHAINS_WITH_HELPERS = [
    "pytest tests/test_a.py && grep -q ok out.txt",
    "node build.js && node --test tests/a.test.js",
    "pytest tests/test_a.py && node check.js",
    "npm ci --silent && node --test tests/a.test.js && grep -q ok out.txt",
    "grep -qx 'X = 1' third.py",
    "npm ci --silent && node checks/test.ts src/adapters/scan.test.ts",
]

CHAINS_WITH_WHOLE_SUITE = [
    "grep -q x guard.py && pytest",
    "{python} guard.py && pytest",
    "pytest && pytest tests/test_a.py",
    "pytest && echo tests/test_a.py",
    "node --test && node build.js",
    "node --test tests/a.test.js && pytest",
    "pytest tests/test_a.py && pytest --doctest-glob tests/*.py",
]


@pytest.mark.parametrize(
    "command", UNKNOWN_OPTION_BYPASSES + FD_REDIRECT_BYPASSES + CHAINS_WITH_WHOLE_SUITE
)
def test_an_unknown_option_fd_redirect_or_whole_suite_chain_is_refused(command: str) -> None:
    assert not load_probe_script().is_targeted(command)


@pytest.mark.parametrize("command", FD_REDIRECT_TARGETS + CHAINS_WITH_HELPERS)
def test_a_target_beside_an_fd_redirect_or_a_helper_is_accepted(command: str) -> None:
    assert load_probe_script().is_targeted(command)


def test_an_attached_fd_redirect_leaves_no_stray_descriptor() -> None:
    script = load_probe_script()
    assert script.shell_tokens("pytest --ignore 2>&1 tests/test_probe.py") == [
        "pytest",
        "--ignore",
        "tests/test_probe.py",
    ]
    assert script.shell_tokens("pytest --maxfail 2 > out.txt tests/test_guard.py") == [
        "pytest",
        "--maxfail",
        "2",
        "tests/test_guard.py",
    ]


INLINE_CODE_AND_NON_TEST_COMMANDS = [
    'bash -c "pytest -q" tests/x.py',
    'sh -c "pytest" tests/x.py',
    'bash -lc "pytest" tests/x.py',
    "sh -c pytest tests/x.py",
    'zsh -c "pytest" tests/x.py',
    'dash -c "pytest" tests/x.py',
    '/bin/bash -c "pytest" tests/x.py',
    'bash -c "pytest -q" -- tests/x.py',
    "bash tests/run.sh tests/x.py",
    'env bash -c "pytest -q" tests/x.py',
    'uv run bash -c "pytest" tests/x.py',
    'pytest tests/a.py && bash -c "pytest -q"',
    'node --test tests/a.test.js && sh -c "pytest"',
    'python -c "import pytest; pytest.main()" tests/x.py',
    '{python} -c "import pytest; pytest.main()" tests/x.py',
    "{python} -c pass tests/x.py",
    'python -Bc "pass" tests/x.py',
    "python -cpass tests/x.py",
    'python -X dev -c "import pytest; pytest.main()" tests/x.py',
    'pytest tests/a.py && python -c "import pytest; pytest.main()"',
    'node -e "process.exit(0)" tests/a.test.js',
    'node --eval "process.exit(0)" tests/a.test.js',
    "echo tests/test_a.py",
    "true tests/a.py",
    "cat tests/a.py",
    "ls tests/a.py",
    "echo ok && cat tests/a.py",
]

CHECKER_TARGETS = [
    "grep -qx 'X = 1' third.py",
    "npm ci --silent && node checks/test.ts src/adapters/scan.test.ts",
    "./scripts/check tests/x.py",
    "scripts/check tests/x.py",
    "python -m pytest -c pyproject.toml tests/x.py",
    "python -W ignore -m pytest tests/x.py",
    "env FOO=1 pytest -q tests/x.py",
]


@pytest.mark.parametrize("command", INLINE_CODE_AND_NON_TEST_COMMANDS)
def test_a_shell_wrapper_or_non_test_command_is_refused(command: str) -> None:
    assert not load_probe_script().is_targeted(command)


@pytest.mark.parametrize("command", CHECKER_TARGETS)
def test_a_checker_or_repo_script_naming_a_test_is_accepted(command: str) -> None:
    assert load_probe_script().is_targeted(command)


LAUNCHER_FLAG_AND_RUNNER_NAME_BYPASSES = [
    'npx -p foo bash -c "pytest" tests/x.py',
    'stdbuf -o L bash -c "pytest" tests/x.py',
    'exec -a foo python3 -c "pass" tests/x.py',
    "echo pytest tests/x.py",
    "cat pytest tests/x.py",
    "printf pytest tests/x.py",
]

PREFIXED_TARGETS = [
    "env -u FOO pytest -q tests/x.py",
    "uv run --locked --all-extras python -m pytest -q -x -p no:cacheprovider tests/test_apps.py",
    "npx vitest run atlas-ui/tests/foo.test.ts::renders",
]


@pytest.mark.parametrize("command", LAUNCHER_FLAG_AND_RUNNER_NAME_BYPASSES)
def test_a_launcher_flag_or_a_runner_name_argument_is_refused(command: str) -> None:
    assert not load_probe_script().is_targeted(command)


@pytest.mark.parametrize("command", PREFIXED_TARGETS)
def test_a_known_prefix_before_a_targeted_runner_is_accepted(command: str) -> None:
    assert load_probe_script().is_targeted(command)


COMMENT_AND_GLOB_BYPASSES = [
    "pytest -q # tests/test_probe.py",
    "{python} -m pytest -q # tests/test_probe.py",
    "pytest tests/test_*.py",
    "pytest tests/test_?.py",
    "pytest tests/test_[ab].py",
    "node --test tests/*.test.ts",
]

COMMENT_AND_GLOB_TARGETS = [
    'node --test "packages/crypto/src/**/*.test.ts"',
    "pytest 'tests/test_x.py::t[a]'",
    'pytest "foo#bar.py"',
    "pytest foo#bar.py",
    "pytest tests/test_a.py # whole suite note",
]

RUNNER_SELECTOR_BYPASSES = [
    "mocha -t 2000",
    "mocha -t2000",
    "mocha --timeout 2000",
    "pytest -t foo",
    "pytest -tfoo",
]

RUNNER_SELECTOR_TARGETS = [
    'mocha -g "my test"',
    "mocha --grep only_sy",
    "mocha --grep=only_sy",
    "jest -t only_sy",
    "vitest -t only_sy",
    "node --test --test-name-pattern only_sy",
    "{python} -m pytest -q -p no:cacheprovider -k only_sy",
]

CHECKER_SCRIPT_BYPASSES = [
    "./scripts/run_all.py",
    "scripts/run_all.py",
    "node tests/run_all.js",
    "node checks/test.ts",
]


@pytest.mark.parametrize(
    "command",
    COMMENT_AND_GLOB_BYPASSES + RUNNER_SELECTOR_BYPASSES + CHECKER_SCRIPT_BYPASSES,
)
def test_a_comment_glob_timeout_or_checker_script_is_refused(command: str) -> None:
    assert not load_probe_script().is_targeted(command)


@pytest.mark.parametrize("command", COMMENT_AND_GLOB_TARGETS + RUNNER_SELECTOR_TARGETS)
def test_a_quoted_glob_or_runner_selector_is_accepted(command: str) -> None:
    assert load_probe_script().is_targeted(command)


NODE_SCRIPT_ARGUMENT_BYPASSES = [
    "node tests/run_all.js --test",
    "node check.js --test",
    "node check.js --test=true",
]

NODE_TEST_RUNNER_TARGETS = [
    "node --test tests/a.test.js",
    "node --experimental-strip-types --test tests/a.test.ts",
    "node --test --experimental-strip-types tests/a.test.ts",
    "node --test=true tests/a.test.js",
]

BUN_SELECTOR_TARGETS = [
    "bun test -t foo",
    "bun test --test-name-pattern foo",
    "bun test --test-name-pattern=foo",
    "bun test -tfoo",
    "bun test tests/a.test.ts",
]

BUN_WHOLE_SUITE = [
    "bun test",
    "bun test -t",
    "bun test --test-name-pattern",
    "bun test --timeout 5000",
]


@pytest.mark.parametrize(
    "command", NODE_SCRIPT_ARGUMENT_BYPASSES + BUN_WHOLE_SUITE + ["mocha -t 2000", "pytest -t foo"]
)
def test_a_node_script_argument_or_bun_whole_suite_is_refused(command: str) -> None:
    assert not load_probe_script().is_targeted(command)


@pytest.mark.parametrize("command", NODE_TEST_RUNNER_TARGETS + BUN_SELECTOR_TARGETS)
def test_a_node_test_runner_or_bun_selector_is_accepted(command: str) -> None:
    assert load_probe_script().is_targeted(command)


SUBCOMMAND_SPOOFS = [
    "bun -r test ./runner -t foo",
    "bun --preload test ./runner -t foo",
    "bun -r test ./runner tests/a.test.ts",
    "bun --preload test ./runner tests/a.test.ts",
    "bun --smol test -t foo",
    "bun --smol test tests/a.test.ts",
    "node --test-reporter --test tests/a.test.js",
    "node --test-name-pattern --test tests/a.test.js",
    "node --title --test tests/a.test.js",
    "node --unknown --test tests/a.test.js",
    "node -r --test script.js tests/a.test.js",
    "node --require --test script.js tests/a.test.js",
    "python -W -m pytest tests/a.py",
    "python -X -m pytest tests/a.py",
    "python -- -m pytest tests/a.py",
    "npm --prefix test x tests/a.js",
    "pnpm --filter test build tests/a.js",
    "yarn --cwd test build tests/a.js",
    "cargo --config test build tests/a.rs",
    "go -C test build -run TestFoo",
    "go -C test test -run TestFoo",
]

SUBCOMMAND_TARGETS = [
    "bun test -t foo",
    "bun test tests/a.test.ts",
    "node --experimental-strip-types --test tests/a.test.ts",
    "node -r ./pre.js --test tests/a.test.js",
    "python -W ignore -m pytest tests/x.py",
    "python -B -m pytest tests/a.py",
    "python -Bm pytest tests/a.py",
    "npm test -- tests/a.js",
    "npm run test -- tests/a.js",
    "go test -run TestFoo ./...",
]


@pytest.mark.parametrize("command", SUBCOMMAND_SPOOFS)
def test_an_option_value_cannot_spoof_a_test_subcommand(command: str) -> None:
    assert not load_probe_script().is_targeted(command)


@pytest.mark.parametrize("command", SUBCOMMAND_TARGETS)
def test_an_immediate_test_subcommand_is_still_accepted(command: str) -> None:
    assert load_probe_script().is_targeted(command)


INTERPRETER_FLAG_TARGETS = [
    "python3 -I -m pytest tests/a.py",
    "python3 -u -m unittest tests/test_a.py",
    "python3 -O -m pytest tests/a.py",
    "python3 -E -m pytest tests/a.py",
    "python3 -X dev -m pytest tests/a.py",
    "python3 -Xutf8 -m pytest tests/a.py",
    "python3 -OO -m pytest tests/a.py",
    "python3 -IB -m pytest tests/a.py",
    "python3 -Im pytest tests/a.py",
    "python3 -I -mpytest tests/a.py",
    "python3 -I -munittest tests/test_a.py",
    "python3 -I tests/a.py",
    "python3 -X importtime -m unittest tests/t.py",
    "python3 -I -W ignore -X dev -m pytest tests/a.py",
    "python3 -I -m pytest -k only_sy",
    "uv run python -I -m pytest tests/a.py",
    "{python} -I -m pytest tests/a.py",
    "node --no-warnings --test tests/a.js",
    "node --enable-source-maps --test tests/a.js",
    "node --experimental-transform-types --test tests/a.ts",
    "node --conditions x --test tests/a.js",
    "node --conditions=x --test tests/a.js",
    "node --import ./p.js --test tests/a.js",
    "node --env-file .env --test tests/a.js",
    "node --test-name-pattern foo --test",
]

INTERPRETER_FLAG_WHOLE_SUITE_OR_SPOOFS = [
    "python3 -I -m pytest",
    "python3 -u -m unittest",
    "python3 -X dev -m pytest",
    "python3 -I -m pytest tests/",
    "python3 -I -m pytest -q -x -p no:cacheprovider",
    "python3 -I -m unittest discover",
    "python3 -Z -m pytest tests/a.py",
    "python3 -I -Z -m pytest tests/a.py",
    "python3 -I -m pytest --bogus tests/a.py",
    "python3 -I -m pytest --ignore tests/a.py",
    "python3 -m pytest -I tests/a.py",
    "python3 -I -m pytest -I tests/a.py",
    "python3 -I -W -m pytest tests/a.py",
    "python3 -I -m json.tool tests/a.py",
    "pytest -I tests/a.py",
    "node --no-warnings --test",
    "node --conditions tests/a.js --test",
    "node --title tests/a.js --test",
    "node --import ./pre.test.js --test",
    "node --experimental-test-coverage --test tests/a.js",
    "node --test-only --test tests/a.js",
    "node --test --no-warnings tests/a.js",
    "node --unknown --test tests/a.test.js",
]


@pytest.mark.parametrize("command", INTERPRETER_FLAG_TARGETS)
def test_an_interpreter_flag_before_the_runner_is_accepted(command: str) -> None:
    assert load_probe_script().is_targeted(command)


@pytest.mark.parametrize("command", INTERPRETER_FLAG_WHOLE_SUITE_OR_SPOOFS)
def test_an_interpreter_flag_never_hides_a_whole_suite_or_unknown_flag(command: str) -> None:
    assert not load_probe_script().is_targeted(command)


def test_affected_runs_only_probes_watching_a_changed_test_file(repo: Path) -> None:
    second = probe("x stays one", "X = 1", "X = 2", "grep -qx 'X = 1' third.py", "third.py")
    write(repo, "third.py", "X = 1\n")
    publish(repo, [CAUGHT, second], full_on=("Makefile", "tests/conftest.py", "*conftest.py"))
    git(repo, "branch", "--force", "base")
    write(repo, "tests/test_guard.py", TEST + "\n")
    commit(repo, "touch test")
    code, report, output = counts(repo, "--affected", "base")
    assert code == 0, output
    assert report == {"scope": "affected", "total": 1, "caught": 1, "survived": 0, "stale": 0}
    assert "NOT merge evidence" in output
    assert not (repo / ".git" / "local-gate-pass").exists()
    assert not (repo / ".git" / "verdict.json").exists()
    assert not (repo / ".git" / "gate-probes.json").exists()


def test_affected_still_runs_all_probes_when_conftest_changes(repo: Path) -> None:
    second = probe("x stays one", "X = 1", "X = 2", "grep -qx 'X = 1' third.py", "third.py")
    write(repo, "third.py", "X = 1\n")
    publish(repo, [CAUGHT, second], full_on=("Makefile", "tests/conftest.py", "*conftest.py"))
    git(repo, "branch", "--force", "base")
    write(repo, "tests/conftest.py", "X = 1\n")
    commit(repo, "touch conftest")
    code, report, output = counts(repo, "--affected", "base")
    assert code == 0, output
    assert report == {"scope": "affected", "total": 2, "caught": 2, "survived": 0, "stale": 0}


@pytest.mark.parametrize(
    "bad_report",
    [
        ".git/gate-probes.json",
        ".git/verdict.json",
        ".git/local-gate-pass",
        ".git/custom.json",
        "verdict.json",
        "local-gate-pass",
        "gate-probes.json",
    ],
)
def test_affected_refuses_gate_report_and_stamp_paths(repo: Path, bad_report: str) -> None:
    target = repo / bad_report
    result = run(repo, "--affected", "base", "--report", str(target))
    assert result.returncode == 2, result.stdout + result.stderr
    assert "may not write" in result.stderr
    assert not target.exists()


def test_cancellation_counts_unexecuted_probes_as_stale(repo: Path) -> None:
    script = load_probe_script()
    publish(repo, [CAUGHT, SURVIVOR])
    original = script.run_probe
    calls = {"n": 0}

    def interrupted(*args: Any, **kwargs: Any) -> tuple[str, str]:
        calls["n"] += 1
        if calls["n"] == 1:
            return original(*args, **kwargs)
        raise KeyboardInterrupt

    script.run_probe = interrupted
    probes, _ = script.load(repo)
    report = script.run_all(repo, probes, scope="all")
    assert report == {"scope": "all", "total": 2, "caught": 1, "survived": 0, "stale": 1}


def test_clean_env_isolates_global_git_config() -> None:
    env = load_probe_script().clean_env()
    assert env["GIT_CONFIG_GLOBAL"] == "/dev/null"
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert env["GIT_AUTHOR_NAME"] == "szejo-test"
    assert env["GIT_AUTHOR_EMAIL"] == "szejo-test@example.com"
    assert env["GIT_COMMITTER_NAME"] == "szejo-test"
    assert env["GIT_COMMITTER_EMAIL"] == "szejo-test@example.com"


def test_probe_runs_with_hermetic_git_env(repo: Path, tmp_path: Path) -> None:
    write(
        repo,
        "tests/test_git_hermetic.py",
        "import subprocess\n"
        "from guard import allowed\n\n\n"
        "def test_temp_repo_commit(tmp_path):\n"
        "    subprocess.run(['git', 'init', '-q'], cwd=tmp_path, check=True)\n"
        "    subprocess.run(\n"
        "        ['git', 'commit', '-q', '--allow-empty', '-m', 'x'], cwd=tmp_path, check=True\n"
        "    )\n"
        "    assert allowed('sy') and not allowed('x')\n",
    )
    entry = probe(
        "hermetic git",
        "return user == 'sy'",
        "return True",
        "{python} -m pytest -q -p no:cacheprovider tests/test_git_hermetic.py",
    )
    publish(repo, [entry])
    home = tmp_path / "hostile-home"
    home.mkdir()
    gitconfig = home / ".gitconfig"
    hostile = "[commit]\n\tgpgsign = true\n[gpg]\n\tprogram = false\n"
    gitconfig.write_text(hostile)
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--all"],
        cwd=repo,
        env=os.environ | {"HOME": str(home), "GIT_CONFIG_GLOBAL": str(gitconfig)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert gitconfig.read_text() == hostile
