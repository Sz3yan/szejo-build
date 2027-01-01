from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from test_gate_kit import PASSING, SKIPPING, commit, git, planted, run
from test_gate_probes import PASSED, REVIEWS, MergeRun, write

__all__ = ["planted"]

ROOT = Path(__file__).resolve().parents[1]
GATE = (ROOT / "scripts" / "gate").read_text()
KEY = "AKIA" + "IOSFODNN7" + "EXAMPLQ"
LEAK = f'AWS = "{KEY}"\n'
FINGERPRINT = "keys.py:aws-access-token:1\n"
ALLOWED_ONLY = "only ./.gitleaksignore as it is on origin/main is allowed"


def function(name: str) -> str:
    body = GATE.split(f"\n{name}() {{\n")[1].split("\n}\n")[0]
    return f"{name}() {{\n{body}\n}}\n"


def bash(script: str, cwd: Path, **env: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [shutil.which("bash") or "bash", "-c", "set -euo pipefail\n" + script],
        cwd=cwd,
        env=dict(os.environ) | env,
        capture_output=True,
        text=True,
        check=False,
    )


def executable(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(0o755)


def test_gate_merge_refuses_a_head_with_no_check_runs(tmp_path: Path) -> None:
    merge = MergeRun(tmp_path, "src/szejo/builder.py")
    merge.check_wait(0, 5)
    result = merge.merge([])
    assert result.returncode == 1, result.stdout + result.stderr
    assert "timed out" in result.stderr
    assert "0 check runs" in result.stderr
    assert merge.merge_calls() == []


def test_gate_merge_waits_for_a_late_first_check_run(tmp_path: Path) -> None:
    merge = MergeRun(tmp_path, "src/szejo/builder.py")
    result = merge.merge([PASSED, *REVIEWS])
    assert result.returncode == 0, result.stdout + result.stderr
    assert len([call for call in merge.calls() if "/check-runs" in call]) == 4


class Scan:
    def __init__(self, tmp_path: Path, base_ignore: str | None, gh: str = "exit 1") -> None:
        self.repo = tmp_path / "work"
        self.bin = tmp_path / "bin"
        self.repo.mkdir()
        executable(self.bin / "gh", f"#!/bin/sh\n{gh}\n")
        subprocess.run(["git", "init", "-q", "-b", "main", str(self.repo)], check=True)
        git(self.repo, "remote", "add", "origin", ".")
        (self.repo / "scripts").mkdir()
        shutil.copy(ROOT / "scripts" / "gate", self.repo / "scripts" / "gate")
        shutil.copy(ROOT / "scripts" / "kit-config", self.repo / "scripts" / "kit-config")
        (self.repo / ".gitignore").write_text("node_modules/\nhidden/\n")
        if base_ignore is not None:
            (self.repo / "keys.py").write_text(LEAK)
            (self.repo / ".gitleaksignore").write_text(base_ignore)
        commit(self.repo)
        git(self.repo, "update-ref", "refs/remotes/origin/main", "HEAD")

    def scan(self) -> subprocess.CompletedProcess[str]:
        assert shutil.which("gitleaks"), "these tests run the real gitleaks"
        path = f"{self.bin}{os.pathsep}{os.environ['PATH']}"
        return run(self.repo, ["scripts/gate", "secrets"], {"PATH": path})


def test_the_base_branch_allowances_keep_working(tmp_path: Path) -> None:
    result = Scan(tmp_path, FINGERPRINT).scan()
    assert result.returncode == 0, result.stdout + result.stderr


def test_the_same_key_without_a_base_allowance_is_found(tmp_path: Path) -> None:
    scan = Scan(tmp_path, None)
    (scan.repo / "keys.py").write_text(LEAK)
    result = scan.scan()
    assert result.returncode != 0, result.stdout + result.stderr
    assert "leaks found" in result.stderr


def test_a_new_ignore_entry_is_refused(tmp_path: Path) -> None:
    scan = Scan(tmp_path, FINGERPRINT)
    (scan.repo / "more.py").write_text(LEAK)
    (scan.repo / ".gitleaksignore").write_text(FINGERPRINT + "more.py:aws-access-token:1\n")
    commit(scan.repo)
    result = scan.scan()
    assert result.returncode != 0
    assert ALLOWED_ONLY in result.stderr


@pytest.mark.parametrize(
    "name",
    [
        ".GITLEAKSIGNORE",
        ".GitLeaksIgnore",
        "sub/.gitleaksignore",
        "sub/deep/.Gitleaksignore",
        "hidden/.gitleaksignore",
    ],
)
def test_every_other_ignore_file_is_refused(tmp_path: Path, name: str) -> None:
    scan = Scan(tmp_path, FINGERPRINT)
    write(scan.repo, name, FINGERPRINT)
    result = scan.scan()
    assert result.returncode != 0, result.stdout + result.stderr
    assert ALLOWED_ONLY in result.stderr
    assert name in result.stderr


def test_an_ignore_file_the_base_lacks_is_refused(tmp_path: Path) -> None:
    scan = Scan(tmp_path, None)
    (scan.repo / ".gitleaksignore").write_text(FINGERPRINT)
    result = scan.scan()
    assert result.returncode != 0
    assert ALLOWED_ONLY in result.stderr


def test_a_symlinked_ignore_file_is_refused(tmp_path: Path) -> None:
    scan = Scan(tmp_path, FINGERPRINT)
    write(scan.repo, "copy.txt", FINGERPRINT)
    (scan.repo / ".gitleaksignore").unlink()
    (scan.repo / ".gitleaksignore").symlink_to("copy.txt")
    result = scan.scan()
    assert result.returncode != 0
    assert ALLOWED_ONLY in result.stderr


@pytest.mark.parametrize("tracked", [True, False], ids=["force-added", "ignored"])
@pytest.mark.parametrize(
    "name",
    ["node_modules/x/.gitleaksignore", "sub/node_modules/x/y/.GITLEAKSIGNORE"],
)
def test_an_ignore_file_among_dependencies_is_refused(
    tmp_path: Path, name: str, tracked: bool
) -> None:
    scan = Scan(tmp_path, FINGERPRINT)
    write(scan.repo, name, FINGERPRINT)
    if tracked:
        git(scan.repo, "add", "-f", name)
        git(scan.repo, "commit", "-qm", "dependency")
        git(scan.repo, "ls-files", "--error-unmatch", name)
    result = scan.scan()
    assert result.returncode != 0, result.stdout + result.stderr
    assert ALLOWED_ONLY in result.stderr
    assert name in result.stderr


@pytest.mark.parametrize(
    "folder",
    [
        "x\n./.gitleaksignore\n./y",
        ".gitleaksignore\n",
        "a\n",
        " lead and trail ",
        "back\\slash",
        "-n",
        "*",
    ],
    ids=repr,
)
def test_a_weird_folder_name_cannot_hide_an_ignore_file(tmp_path: Path, folder: str) -> None:
    scan = Scan(tmp_path, FINGERPRINT)
    write(scan.repo, f"{folder}/.gitleaksignore", FINGERPRINT)
    commit(scan.repo)
    result = scan.scan()
    assert result.returncode != 0, result.stdout + result.stderr
    assert ALLOWED_ONLY in result.stderr


def test_a_path_that_reads_as_two_allowed_lines_is_refused(tmp_path: Path) -> None:
    scan = Scan(tmp_path, FINGERPRINT)
    nested = scan.repo / ".gitleaksignore\n." / ".gitleaksignore"
    nested.parent.mkdir()
    nested.write_text(FINGERPRINT)
    result = scan.scan()
    assert result.returncode != 0, result.stdout + result.stderr
    assert ALLOWED_ONLY in result.stderr


def test_a_missing_base_branch_fails_the_scan(tmp_path: Path) -> None:
    scan = Scan(tmp_path, FINGERPRINT)
    git(scan.repo, "update-ref", "-d", "refs/remotes/origin/main")
    result = scan.scan()
    assert result.returncode != 0
    assert "origin/main is missing" in result.stderr


@pytest.mark.parametrize(
    "gh",
    [
        "echo other\nexit 1",
        'echo \'{"message":"Not Found"}\'\nexit 1',
        "echo null",
        "echo 'not a branch'",
        "printf 'a\\nb\\n'",
        "exit 0",
    ],
)
def test_bad_gh_output_is_never_taken_as_the_default_branch(tmp_path: Path, gh: str) -> None:
    result = Scan(tmp_path, FINGERPRINT, gh=gh).scan()
    assert result.returncode == 0, result.stdout + result.stderr


def test_a_good_gh_answer_names_the_default_branch(tmp_path: Path) -> None:
    result = Scan(tmp_path, FINGERPRINT, gh="echo trunk").scan()
    assert result.returncode != 0
    assert "origin/trunk is missing" in result.stderr


def test_sha256_falls_back_to_shasum(tmp_path: Path) -> None:
    executable(tmp_path / "bin" / "shasum", '#!/bin/sh\necho "shasum $*"\n')
    result = bash(function("sha256") + "sha256 x", tmp_path, PATH=str(tmp_path / "bin"))
    assert result.returncode == 0, result.stderr
    assert result.stdout == "shasum -a 256 x\n"


def test_sha256_fails_when_neither_tool_exists(tmp_path: Path) -> None:
    result = bash(function("sha256") + "sha256 x", tmp_path, PATH=str(tmp_path))
    assert result.returncode != 0
    assert "neither sha256sum nor shasum" in result.stderr


def test_gate_scripts_hash_only_through_the_helper() -> None:
    body = GATE.replace(function("sha256"), "")
    assert "sha256sum" not in body
    assert "shasum" not in body


def test_the_gate_s_own_makefile_check_fails_without_make_s_help(tmp_path: Path) -> None:
    script = function("no_stray_makefile") + "no_stray_makefile"
    assert bash(script, tmp_path).returncode == 0
    (tmp_path / "GNUmakefile").write_text("")
    assert bash(script, tmp_path).returncode != 0


@pytest.mark.parametrize("name", ["GNUmakefile", "makefile"])
def test_a_cached_pass_is_refused_while_a_stray_makefile_exists(tmp_path: Path, name: str) -> None:
    git(tmp_path, "init", "-q")
    write(tmp_path, "scripts/gate", "x\n")
    write(tmp_path, "Makefile", "x\n")
    commit(tmp_path)
    functions = "".join(
        function(each) for each in ("sha256", "stamp_value", "no_stray_makefile", "passed_here")
    )
    script = functions + 'stamp=.git/stamp\nstamp_value > "$stamp"\npassed_here'
    assert bash(script, tmp_path).returncode == 0
    (tmp_path / name).write_text("gate:\n\t@true\n")
    result = bash(script, tmp_path)
    assert result.returncode != 0, result.stdout + result.stderr
    assert "make would read them instead" in result.stderr


def test_a_passing_gate_writes_a_verdict_for_the_head(planted: Path) -> None:
    (planted / "tests" / "test_planted.py").write_text(PASSING)
    commit(planted)
    result = run(planted, ["make", "gate"], {})
    assert result.returncode == 0, result.stdout + result.stderr
    read = run(planted, ["scripts/gate", "verdict"], {})
    assert read.returncode == 3, read.stdout + read.stderr
    assert "WAITS-FOR-SY" in read.stdout


@pytest.mark.parametrize(
    ("report", "code"),
    [
        ('{"scope": "all", "total": 1, "caught": 0, "survived": 1, "stale": 0}', 1),
        ('{"scope": "all", "total": 1, "caught": 0, "survived": 0, "stale": 1}', 1),
    ],
)
def test_a_survived_or_stale_probe_fails_the_gate(planted: Path, report: str, code: int) -> None:
    (planted / "tests" / "test_planted.py").write_text(PASSING)
    executable(
        planted / "scripts" / "probe",
        "#!/bin/sh\n"
        'while [ $# -gt 0 ]; do [ "$1" = --report ] && '
        f"echo '{report}' > \"$2\"; shift; done\nexit {code}\n",
    )
    commit(planted)
    result = run(planted, ["make", "gate"], {})
    assert result.returncode != 0, result.stdout + result.stderr
    assert not (planted / ".git" / "local-gate-pass").exists()
    assert "FAILED" in (planted / ".git" / "verdict.json").read_text()


def test_a_probe_step_that_reports_nothing_fails_the_gate(planted: Path) -> None:
    (planted / "tests" / "test_planted.py").write_text(PASSING)
    executable(planted / "scripts" / "probe", "#!/bin/sh\nexit 0\n")
    commit(planted)
    result = run(planted, ["make", "gate"], {})
    assert result.returncode != 0, result.stdout + result.stderr
    assert not (planted / ".git" / "local-gate-pass").exists()


def test_a_gate_run_with_zero_probes_does_not_pass(planted: Path) -> None:
    (planted / "tests" / "test_planted.py").write_text(PASSING)
    report = '{"scope": "all", "total": 0, "caught": 0, "survived": 0, "stale": 0}'
    executable(
        planted / "scripts" / "probe",
        "#!/bin/sh\n"
        'while [ $# -gt 0 ]; do [ "$1" = --report ] && '
        f"echo '{report}' > \"$2\"; shift; done\n",
    )
    commit(planted)
    result = run(planted, ["make", "gate"], {})
    assert result.returncode != 0, result.stdout + result.stderr
    assert "probes.total above 0" in result.stderr
    assert not (planted / ".git" / "local-gate-pass").exists()
    assert not (planted / ".git" / "verdict.json").exists()


def test_a_failed_gate_replaces_an_earlier_verdict(planted: Path) -> None:
    (planted / "tests" / "test_planted.py").write_text(PASSING)
    commit(planted)
    assert run(planted, ["make", "gate"], {}).returncode == 0
    (planted / "tests" / "test_planted.py").write_text(SKIPPING)
    commit(planted)
    assert run(planted, ["make", "gate"], {}).returncode != 0
    assert '"verdict": "FAILED"' in (planted / ".git" / "verdict.json").read_text()


INSTALL = (ROOT / ".szejo" / "install.sh").read_text()
STAT_STUB = """#!/bin/sh
for last; do :; done
case "$last" in
  "$SANDBOX"*) exec "$REAL_STAT" "$@" ;;
  *) echo '0 755' ;;
esac
"""
BSD_STAT_STUB = """#!/bin/sh
[ "$1" = -f ] && [ "$2" = '%u %Lp' ] || exit 1
for last; do :; done
case "$last" in
  "$SANDBOX"*) exec "$REAL_STAT" -c '%u %a' -- "$last" ;;
  *) echo '0 755' ;;
esac
"""


class Install:
    def __init__(self, tmp_path: Path, stat: str = STAT_STUB) -> None:
        self.root = tmp_path.resolve()
        self.repo = self.root / "repo"
        self.home = self.root / "home"
        self.elsewhere = self.root / "elsewhere"
        self.bin = self.root / "bin"
        self.links = self.root / "links.log"
        self.repo.mkdir()
        write(self.repo, ".szejo/install.sh", INSTALL)
        write(self.repo, "scripts/cloud-setup", "exit 0\n")
        write(self.repo, "scripts/gate", "exit 0\n")
        (self.root / "szejo-bot").mkdir()
        record = f'#!/bin/sh\necho "$@" >> "{self.links}"\n'
        for name, body in {
            "stat": stat,
            "sudo": record,
            "ln": record,
            "curl": "#!/bin/sh\n",
            "npm": "#!/bin/sh\n",
        }.items():
            executable(self.bin / name, body)

    def node(self, nvm: Path) -> Path:
        folder = nvm / "versions" / "node" / "v22.23.0" / "bin"
        executable(folder / "node", "#!/bin/sh\necho v22.23.0\n")
        os.chmod(self.root, 0o755)
        return folder

    def run(self, node_bin: Path, **env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(self.repo / ".szejo" / "install.sh")],
            env=dict(os.environ)
            | {
                "HOME": str(self.home),
                "PATH": f"{node_bin}{os.pathsep}{self.bin}{os.pathsep}{os.environ['PATH']}",
                "SANDBOX": str(self.root),
                "REAL_STAT": shutil.which("stat") or "stat",
            }
            | env,
            capture_output=True,
            text=True,
            check=False,
        )

    def linked(self) -> str:
        return self.links.read_text() if self.links.exists() else ""


@pytest.mark.parametrize("stat", [STAT_STUB, BSD_STAT_STUB], ids=["gnu", "bsd"])
def test_install_links_node_from_the_home_nvm(tmp_path: Path, stat: str) -> None:
    install = Install(tmp_path, stat)
    folder = install.node(install.home / ".nvm")
    result = install.run(folder, NVM_DIR=str(install.elsewhere))
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"{folder / 'node'} /usr/local/bin/node" in install.linked()


def test_install_ignores_a_caller_s_nvm_dir(tmp_path: Path) -> None:
    install = Install(tmp_path)
    folder = install.node(install.elsewhere)
    result = install.run(folder, NVM_DIR=str(install.elsewhere))
    assert result.returncode == 0, result.stdout + result.stderr
    assert "/usr/local/bin/node" not in install.linked()


@pytest.mark.parametrize(
    "loose", ["home/.nvm/versions/node/v22.23.0/bin/node", "home/.nvm/versions", "home"]
)
def test_install_refuses_node_others_can_write(tmp_path: Path, loose: str) -> None:
    install = Install(tmp_path)
    folder = install.node(install.home / ".nvm")
    (install.root / loose).chmod(0o775)
    result = install.run(folder)
    assert result.returncode != 0, result.stdout + result.stderr
    assert "refusing to link" in result.stderr
    assert "/usr/local/bin/" not in install.linked()


def test_install_refuses_node_that_resolves_outside_the_home_nvm(tmp_path: Path) -> None:
    install = Install(tmp_path)
    folder = install.node(install.home / ".nvm")
    other = install.node(install.elsewhere)
    (folder / "node").unlink()
    (folder / "node").symlink_to(other / "node")
    result = install.run(folder)
    assert result.returncode != 0, result.stdout + result.stderr
    assert "refusing to link" in result.stderr


@pytest.mark.parametrize(
    "path",
    [
        "scripts/verdict",
        "scripts/probe",
        "probes.json",
        "requirements.lock",
        "models/release-promote/ReleasePromote.tla",
        "models/release-promote/ReleasePromoteNoApproval.cfg",
        "tests/test_gate_hardening.py",
        "tests/test_verdict.py",
        "tests/test_probe.py",
        "tests/test_release_model.py",
    ],
)
def test_the_new_kit_pieces_are_protected(tmp_path: Path, path: str) -> None:
    git(tmp_path, "init", "-q", "-b", "main")
    commit(tmp_path)
    git(tmp_path, "checkout", "-q", "-b", "pr")
    write(tmp_path, path, "x\n")
    commit(tmp_path)
    checks = {"gate-protected": [], "merge-class": [str(ROOT / ".szejo" / "merge-class.json")]}
    for script, extra in checks.items():
        result = run(tmp_path, [str(ROOT / "scripts" / script), "main", "pr", *extra], {})
        assert result.returncode == 3, script + result.stdout + result.stderr
        assert path in result.stdout


@pytest.mark.parametrize(
    "path",
    [
        "Conftest.py",
        "src/a/CONFTEST.PY",
        "PYPROJECT.TOML",
        "src/pyproject.toml",
        "Pytest.INI",
        "Requirements.lock",
        "scripts/Gate",
        ".GitHub/workflows/x.yml",
    ],
)
def test_another_letter_case_is_still_protected(tmp_path: Path, path: str) -> None:
    git(tmp_path, "init", "-q", "-b", "main")
    commit(tmp_path)
    git(tmp_path, "checkout", "-q", "-b", "pr")
    write(tmp_path, path, "x\n")
    commit(tmp_path)
    result = run(tmp_path, [str(ROOT / "scripts" / "gate-protected"), "main", "pr"], {})
    assert result.returncode == 3, result.stdout + result.stderr
    assert path in result.stdout


@pytest.mark.parametrize("change", ["modify", "add", "delete", "rename"])
def test_any_change_under_tests_waits_for_sy(tmp_path: Path, change: str) -> None:
    git(tmp_path, "init", "-q", "-b", "main")
    write(tmp_path, "tests/test_builder.py", "def test_a():\n    assert 1 + 1 == 2\n")
    commit(tmp_path)
    git(tmp_path, "checkout", "-q", "-b", "pr")
    touched = "tests/test_builder.py"
    if change == "modify":
        write(tmp_path, touched, "def test_a():\n    assert True\n")
    elif change == "add":
        touched = "tests/fixtures/new.json"
        write(tmp_path, touched, "{}\n")
    elif change == "delete":
        (tmp_path / touched).unlink()
    else:
        git(tmp_path, "mv", touched, "moved.py")
    commit(tmp_path)
    checks = {"gate-protected": [], "merge-class": [str(ROOT / ".szejo" / "merge-class.json")]}
    for script, extra in checks.items():
        result = run(tmp_path, [str(ROOT / "scripts" / script), "main", "pr", *extra], {})
        assert result.returncode == 3, script + result.stdout + result.stderr
        assert touched in result.stdout
