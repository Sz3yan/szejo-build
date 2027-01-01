from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from test_gate_probes import commit, git, write

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "verdict"
NO_PROBES = {"scope": "all", "total": 0, "caught": 0, "survived": 0, "stale": 0}
TWO_PROBES = {"scope": "all", "total": 2, "caught": 2, "survived": 0, "stale": 0}
GATE_STEPS = ("gate-checks", "secrets", "probes")


def passed(*names: str) -> list[dict[str, str]]:
    return [{"name": name, "result": "passed"} for name in names]


def also(result: str) -> list[dict[str, str]]:
    return [*passed(*GATE_STEPS), {"name": "x", "result": result}]


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    folder = tmp_path / "repo"
    folder.mkdir()
    git(folder, "init", "-q", "-b", "main")
    git(folder, "remote", "add", "origin", "https://github.com/octo/demo.git")
    commit(folder, "base")
    return folder


def document(folder: Path, **changes: Any) -> dict[str, Any]:
    head = git(folder, "rev-parse", "HEAD")
    good = {
        "schema": "szejo.verdict",
        "version": 1,
        "kind": "gate",
        "repo": "octo/demo",
        "head": head,
        "base": head,
        "steps": passed(*GATE_STEPS),
        "skipped": 0,
        "probes": TWO_PROBES,
        "merge_class": "auto-mergeable",
        "verdict": "VERIFIED",
    }
    return good | changes


def verdict(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args], cwd=repo, capture_output=True, text=True, check=False
    )


def read(repo: Path, content: object) -> subprocess.CompletedProcess[str]:
    path = repo.parent / "verdict.json"
    path.write_text(content if isinstance(content, str) else json.dumps(content))
    return verdict(repo, "read", str(path))


def test_a_verified_verdict_is_mergeable(repo: Path) -> None:
    result = read(repo, document(repo))
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.startswith("MERGEABLE: VERIFIED")


@pytest.mark.parametrize(
    "missing",
    [
        "schema",
        "version",
        "kind",
        "repo",
        "head",
        "base",
        "steps",
        "skipped",
        "probes",
        "merge_class",
        "verdict",
    ],
)
def test_a_missing_field_is_rejected(repo: Path, missing: str) -> None:
    content = document(repo)
    del content[missing]
    result = read(repo, content)
    assert result.returncode == 1
    assert missing in result.stderr


@pytest.mark.parametrize(
    "changes",
    [
        {"skipped": 1},
        {"skipped": None},
        {"skipped": "0"},
        {"skipped": False},
        {"skipped": -1},
        {"version": 2},
        {"version": True},
        {"schema": "other"},
        {"repo": "octo/other"},
        {"repo": ""},
        {"head": "a" * 40},
        {"head": "abc1234"},
        {"base": "b" * 40},
        {"steps": []},
        {"steps": also("skipped")},
        {"steps": also("failed")},
        {"steps": also("partial")},
        {"kind": "other"},
        {"probes": NO_PROBES},
        {"probes": {"scope": "affected", "total": 2, "caught": 2, "survived": 0, "stale": 0}},
        {"probes": {"scope": "base", "total": 2, "caught": 2, "survived": 0, "stale": 0}},
        {"probes": {"scope": "only", "total": 2, "caught": 2, "survived": 0, "stale": 0}},
        {"probes": {"scope": "bad", "total": 2, "caught": 2, "survived": 0, "stale": 0}},
        {"probes": {"total": 2, "caught": 2, "survived": 0, "stale": 0}},
        {"probes": {"scope": "all", "total": 1, "caught": 0, "survived": 1, "stale": 0}},
        {"probes": {"scope": "all", "total": 1, "caught": 0, "survived": 0, "stale": 1}},
        {"probes": {"scope": "all", "total": 2, "caught": 1, "survived": 0, "stale": 0}},
        {"probes": {"scope": "all", "total": 0, "caught": 0, "survived": 0}},
        {"merge_class": "sy-only"},
        {"merge_class": "anything"},
        {"verdict": "PASSED"},
        {"verdict": "verified"},
        {"extra": 1},
    ],
    ids=repr,
)
def test_bad_evidence_is_rejected(repo: Path, changes: dict[str, Any]) -> None:
    result = read(repo, document(repo, **changes))
    assert result.returncode == 1, result.stdout + result.stderr
    assert "MERGEABLE:" not in result.stdout.replace("NOT MERGEABLE:", "")


@pytest.mark.parametrize("content", ["", "not json", "[]", "null"])
def test_an_unreadable_verdict_is_rejected(repo: Path, content: str) -> None:
    assert read(repo, content).returncode == 1
    assert verdict(repo, "read", str(repo / "absent.json")).returncode == 1


def test_a_verdict_for_an_older_head_is_rejected(repo: Path) -> None:
    old = document(repo)
    commit(repo, "next")
    result = read(repo, old)
    assert result.returncode == 1
    assert "is not the current HEAD" in result.stderr


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"merge_class": "sy-only", "verdict": "WAITS-FOR-SY"}, 3),
        ({"steps": also("partial"), "verdict": "VERIFIED-HERE-PARTIAL"}, 1),
        ({"steps": also("failed"), "verdict": "FAILED"}, 1),
        ({"verdict": "FAILED"}, 1),
    ],
)
def test_the_reader_only_merges_verified(repo: Path, changes: dict[str, Any], code: int) -> None:
    result = read(repo, document(repo, **changes))
    assert result.returncode == code, result.stdout + result.stderr
    assert result.stdout.startswith("NOT MERGEABLE")


def report(repo: Path, skipped: int = 0, tests: int = 3) -> str:
    path = repo.parent / "junit.xml"
    path.write_text(f'<testsuites><testsuite tests="{tests}" skipped="{skipped}"/></testsuites>\n')
    return str(path)


def writer(
    repo: Path, *extra: str, junit: str | None = None, steps: tuple[str, ...] = GATE_STEPS
) -> subprocess.CompletedProcess[str]:
    return verdict(
        repo,
        "write",
        "--out",
        str(repo.parent / "out.json"),
        "--base",
        "main",
        "--junit",
        junit or report(repo),
        "--merge-class",
        "auto-mergeable",
        *(word for name in steps for word in ("--step", f"{name}=passed")),
        *extra,
    )


def probe_report(repo: Path, content: dict[str, Any] = TWO_PROBES) -> str:
    path = repo.parent / "probes.json"
    path.write_text(json.dumps(content))
    return str(path)


def test_the_writer_records_the_head_and_reads_back(repo: Path) -> None:
    result = writer(repo, "--probes", probe_report(repo))
    assert result.returncode == 0, result.stdout + result.stderr
    written = json.loads((repo.parent / "out.json").read_text())
    assert written["head"] == git(repo, "rev-parse", "HEAD")
    assert written["repo"] == "octo/demo"
    assert written["verdict"] == "VERIFIED"
    assert verdict(repo, "read", str(repo.parent / "out.json")).returncode == 0


@pytest.mark.parametrize(
    ("junit", "message"),
    [("skipped", "skipped count must be 0"), ("empty", "records no tests"), ("absent", "cannot")],
)
def test_the_writer_takes_the_skip_count_from_the_test_report(
    repo: Path, junit: str, message: str
) -> None:
    path = {
        "skipped": lambda: report(repo, skipped=1),
        "empty": lambda: report(repo, tests=0),
        "absent": lambda: str(repo.parent / "none.xml"),
    }[junit]()
    result = writer(repo, "--probes", probe_report(repo), junit=path)
    assert result.returncode == 1
    assert message in result.stderr
    assert not (repo.parent / "out.json").exists()


def test_the_writer_refuses_a_head_that_moved(repo: Path) -> None:
    old = git(repo, "rev-parse", "HEAD")
    write(repo, "a.txt", "a\n")
    commit(repo, "next")
    result = writer(repo, "--head", old, "--probes", probe_report(repo))
    assert result.returncode == 1
    assert "HEAD moved" in result.stderr


def refused(result: subprocess.CompletedProcess[str], message: str) -> None:
    assert result.returncode == 1, result.stdout + result.stderr
    assert message in result.stderr
    assert "MERGEABLE:" not in result.stdout


@pytest.mark.parametrize("claimed", ["VERIFIED", "WAITS-FOR-SY"])
@pytest.mark.parametrize("missing", GATE_STEPS)
def test_a_gate_verdict_missing_a_step_is_refused(repo: Path, missing: str, claimed: str) -> None:
    steps = passed(*(name for name in GATE_STEPS if name != missing))
    merge_class = "sy-only" if claimed == "WAITS-FOR-SY" else "auto-mergeable"
    content = document(repo, steps=steps, verdict=claimed, merge_class=merge_class)
    refused(read(repo, content), f"steps passed: {missing}")


@pytest.mark.parametrize("result", ["partial", "failed"])
@pytest.mark.parametrize("name", GATE_STEPS)
def test_a_gate_verdict_with_a_step_not_passed_is_refused(
    repo: Path, name: str, result: str
) -> None:
    steps = [{"name": s, "result": result if s == name else "passed"} for s in GATE_STEPS]
    refused(read(repo, document(repo, steps=steps)), f"steps passed: {name}")


def test_a_gate_verdict_with_no_probes_is_refused(repo: Path) -> None:
    refused(read(repo, document(repo, probes=NO_PROBES)), "probes.total above 0")


@pytest.mark.parametrize("missing", GATE_STEPS)
def test_the_writer_refuses_a_gate_pass_without_a_step(repo: Path, missing: str) -> None:
    steps = tuple(name for name in GATE_STEPS if name != missing)
    result = writer(repo, "--probes", probe_report(repo), steps=steps)
    refused(result, f"steps passed: {missing}")
    assert not (repo.parent / "out.json").exists()


@pytest.mark.parametrize("probes", [None, NO_PROBES])
def test_the_writer_refuses_a_gate_pass_without_probes(
    repo: Path, probes: dict[str, Any] | None
) -> None:
    extra = ("--probes", probe_report(repo, probes)) if probes else ()
    refused(writer(repo, *extra), "probes.total above 0")
    assert not (repo.parent / "out.json").exists()


@pytest.mark.parametrize("scope", ["affected", "base", "only"])
def test_the_writer_and_reader_refuse_non_all_probe_scope(repo: Path, scope: str) -> None:
    partial = {"scope": scope, "total": 2, "caught": 2, "survived": 0, "stale": 0}
    refused(writer(repo, "--probes", probe_report(repo, partial)), "probes.scope 'all'")
    assert not (repo.parent / "out.json").exists()
    refused(read(repo, document(repo, probes=partial)), "probes.scope 'all'")


def test_verdict_requires_probe_total_to_match_head_probes_json(repo: Path) -> None:
    probes_doc = {
        "full_on": [],
        "probes": [
            {"name": "p1", "edits": [{"file": "a", "old": "1", "new": "2"}], "test": "pytest a.py"},
            {"name": "p2", "edits": [{"file": "a", "old": "1", "new": "2"}], "test": "pytest a.py"},
            {"name": "p3", "edits": [{"file": "a", "old": "1", "new": "2"}], "test": "pytest a.py"},
        ],
    }
    write(repo, "probes.json", json.dumps(probes_doc))
    commit(repo, "add probes.json")
    short = {"scope": "all", "total": 2, "caught": 2, "survived": 0, "stale": 0}
    refused(writer(repo, "--probes", probe_report(repo, short)), "all 3 probes")
    refused(read(repo, document(repo, probes=short)), "all 3 probes")
    full = {"scope": "all", "total": 3, "caught": 3, "survived": 0, "stale": 0}
    assert writer(repo, "--probes", probe_report(repo, full)).returncode == 0
    assert read(repo, document(repo, probes=full)).returncode == 0


def test_the_writer_records_a_failed_gate_run_that_stopped_early(repo: Path) -> None:
    result = writer(repo, "--step", "secrets=failed", steps=("gate-checks",))
    assert result.returncode == 0, result.stdout + result.stderr
    assert json.loads((repo.parent / "out.json").read_text())["verdict"] == "FAILED"


@pytest.mark.parametrize("probes", [TWO_PROBES, NO_PROBES])
def test_a_verify_verdict_is_never_mergeable(repo: Path, probes: dict[str, Any]) -> None:
    result = writer(
        repo,
        "--kind",
        "verify",
        "--probes",
        probe_report(repo, probes),
        steps=("gate", "protected", *GATE_STEPS),
    )
    assert result.returncode == 0, result.stdout + result.stderr
    written = json.loads((repo.parent / "out.json").read_text())
    assert (written["kind"], written["verdict"]) == ("verify", "VERIFIED")
    answer = verdict(repo, "read", str(repo.parent / "out.json"))
    assert answer.returncode == 1, answer.stdout + answer.stderr
    assert answer.stdout.startswith("NOT MERGEABLE")
