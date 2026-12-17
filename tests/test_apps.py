from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from szejo import apps
from szejo.apps import AppError
from szejo.discovery import SzejoPaths, find_szejo_paths
from szejo.hostconfig import HostConfig

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIG = HostConfig(suffix="build.example.internal", listen="192.0.2.10")


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


@pytest.fixture
def remote(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    base = tmp_path / "remotes"
    repo = base / "octo" / "Demo_App"
    repo.mkdir(parents=True)
    _git(repo, "-c", "init.defaultBranch=main", "init", "-q")
    (repo / "README").write_text("v1\n", encoding="utf-8")
    _git(repo, "add", "README")
    _git(repo, "commit", "-q", "-m", "v1")
    monkeypatch.setenv(apps.GIT_BASE_ENV, base.as_uri())
    return repo


@pytest.fixture
def paths(tmp_path: Path) -> SzejoPaths:
    root = tmp_path / "host"
    root.mkdir()
    shutil.copytree(REPO_ROOT / ".szejo" / "schemas", root / ".szejo" / "schemas")
    return find_szejo_paths(root)


def _commit(repo: Path, branch: str, text: str) -> str:
    _git(repo, "checkout", "-q", "-B", branch)
    (repo / "README").write_text(text, encoding="utf-8")
    _git(repo, "commit", "-q", "-am", text)
    sha = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "-q", "main")
    return sha


def test_add_uses_the_default_branch_and_a_dns_safe_name(remote: Path, paths: SzejoPaths) -> None:
    app = apps.add_app(paths, "octo/Demo_App")
    assert app == apps.App(name="demo-app", repo="octo/Demo_App", production_branch="main")
    assert apps.load_apps(paths) == [app]


def test_add_refuses_bad_input(remote: Path, paths: SzejoPaths) -> None:
    with pytest.raises(AppError, match="owner/repo"):
        apps.add_app(paths, "not a repo")
    with pytest.raises(AppError, match="does not exist"):
        apps.add_app(paths, "octo/Demo_App", branch="nope")
    with pytest.raises(AppError, match="cannot read the repo"):
        apps.add_app(paths, "octo/missing")
    apps.add_app(paths, "octo/Demo_App", name="demo")
    with pytest.raises(AppError, match="already watches"):
        apps.add_app(paths, "octo/Other", name="demo")


def test_poll_reports_new_updated_and_deleted_branches(remote: Path, paths: SzejoPaths) -> None:
    apps.add_app(paths, "octo/Demo_App", name="demo")
    first = apps.poll_once(paths)
    assert [(c.branch, c.kind) for c in first] == [("main", "new")]
    assert apps.poll_once(paths) == []

    login = _commit(remote, "new-login", "login\n")
    assert [(c.branch, c.kind, c.after) for c in apps.poll_once(paths)] == [
        ("new-login", "new", login)
    ]
    login2 = _commit(remote, "new-login", "login 2\n")
    changed = apps.poll_once(paths)
    assert [(c.branch, c.kind, c.before, c.after) for c in changed] == [
        ("new-login", "updated", login, login2)
    ]
    _git(remote, "branch", "-q", "-D", "new-login")
    assert [(c.branch, c.kind) for c in apps.poll_once(paths)] == [("new-login", "deleted")]


def test_status_shows_live_then_branches(remote: Path, paths: SzejoPaths) -> None:
    assert apps.status_lines(paths, CONFIG) == ["no apps yet: run szejo add owner/repo"]
    apps.add_app(paths, "octo/Demo_App", name="demo")
    assert "not checked yet" in apps.status_lines(paths, CONFIG)[1]
    _commit(remote, "feature/Login_v2", "x\n")
    apps.poll_once(paths)
    lines = apps.status_lines(paths, CONFIG)
    assert lines[0].startswith("demo  live ")
    assert lines[0].endswith("nothing promoted yet: szejo promote demo <branch>")
    assert lines[1].strip().startswith("main ") and lines[1].endswith("waiting to build")
    assert lines[2].strip().startswith("feature/Login_v2 ")


@pytest.mark.parametrize(
    "branch", ["main", "new-login", "feature/Login_v2", "UPPER", "x" * 80, "--", "ü"]
)
def test_branch_labels_are_dns_labels(branch: str) -> None:
    label = apps.label_for(branch)
    assert apps.LABEL.match(label)
    if apps.LABEL.match(branch):
        assert label == branch


def test_distinct_branches_get_distinct_labels() -> None:
    assert apps.label_for("feature/a") != apps.label_for("feature-a")
    assert apps.label_for("Fix") != apps.label_for("FIX")
