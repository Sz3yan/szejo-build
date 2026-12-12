from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from szejo import apps, audit, builder, history, previews, production
from szejo.discovery import SzejoPaths, find_szejo_paths
from szejo.history import HistoryError

REPO_ROOT = Path(__file__).resolve().parents[1]
COMPOSE = "services:\n  web:\n    build: .\n    expose:\n      - '8080'\n"


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


@pytest.fixture
def paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SzejoPaths:
    base = tmp_path / "remotes"
    repo = base / "octo" / "demo"
    repo.mkdir(parents=True)
    _git(repo, "-c", "init.defaultBranch=main", "init", "-q")
    (repo / "compose.yaml").write_text(COMPOSE, encoding="utf-8")
    (repo / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "v1")
    monkeypatch.setenv(apps.GIT_BASE_ENV, base.as_uri())
    monkeypatch.setattr(builder, "docker_build", lambda *a: "sha256:" + "d" * 64)
    root = tmp_path / "host"
    root.mkdir()
    shutil.copytree(REPO_ROOT / ".szejo" / "schemas", root / ".szejo" / "schemas")
    found = find_szejo_paths(root)
    apps.add_app(found, "octo/demo", name="demo")
    apps.poll_once(found)
    builder.build_pending(found)
    return found


def _log(paths: SzejoPaths, action: str, **data: object) -> None:
    audit.append(audit.resolve_path(paths.root), action, {"app": "demo", **data})


def test_deploys_lists_releases_newest_first(paths: SzejoPaths) -> None:
    a, b = "a" * 40, "b" * 40
    _log(paths, audit.DEPLOY_APPLIED, kind="promote", commit=a, branch="main", approved_by="sy")
    _log(paths, audit.RELEASE_HEALTHY, commit=a, health=200)
    _log(
        paths,
        audit.DEPLOY_APPLIED,
        kind="promote",
        commit=b,
        branch="new-login",
        approved_by="sy",
        replaces=a,
    )
    _log(paths, audit.RELEASE_ROLLED_BACK, commit=b, kept=a, reason="health check gave 500")
    audit.append(audit.resolve_path(paths.root), audit.RELEASE_HEALTHY, {"app": "other"})
    lines = history.deploy_lines(paths, "demo")
    words = [line.split("UTC  ")[1] for line in lines[:-1]]
    assert words == [
        "refused      bbbbbbb  health check gave 500, kept aaaaaaa",
        "approved     bbbbbbb  from new-login  by sy, replacing aaaaaaa",
        "live         aaaaaaa  /health 200",
        "approved     aaaaaaa  from main  by sy",
    ]
    assert lines[-1] == "history is intact ✓ (5 events in the audit log)"


def test_deploys_with_no_releases_says_how_to_make_one(paths: SzejoPaths) -> None:
    assert history.deploy_lines(paths, "demo")[0] == (
        "demo has no releases yet: szejo promote demo <branch>"
    )


def test_build_log_prints_for_a_branch(
    paths: SzejoPaths, capsys: pytest.CaptureFixture[str]
) -> None:
    code = history.logs(paths, "demo", "main", follow=False, build=True, lines=10)
    assert code == 0
    assert "secret scan: nothing found" in capsys.readouterr().out
    with pytest.raises(HistoryError, match="needs a branch"):
        history.logs(paths, "demo", None, follow=False, build=True, lines=10)
    with pytest.raises(HistoryError, match="no branch 'nope'"):
        history.build_log(paths, "demo", "nope")


def test_logs_follow_the_preview_or_production_web_service(paths: SzejoPaths) -> None:
    ran: list[list[str]] = []
    with pytest.raises(HistoryError, match="no preview running"):
        history.logs(paths, "demo", "main", follow=False, build=False, lines=10, run=ran.append)
    with pytest.raises(HistoryError, match="nothing in production"):
        history.logs(paths, "demo", None, follow=False, build=False, lines=10, run=ran.append)
    commit = apps.load_state(paths, "demo")["branches"]["main"]["commit"]
    previews.save_registry(
        paths, {"szejo-demo-main-x": {"app": "demo", "branch": "main", "commit": commit}}
    )
    production.save(paths, "demo", {"current": {"commit": commit, "project": "szejo-demo-prod-1"}})

    def keep(args: list[str]) -> int:
        ran.append(args)
        return 0

    history.logs(paths, "demo", "main", follow=True, build=False, lines=50, run=keep)
    history.logs(paths, "demo", None, follow=False, build=False, lines=10, run=keep)
    assert ran == [
        ["docker", "compose", "-p", "szejo-demo-main-x", "logs", "--no-log-prefix"]
        + ["--tail", "50", "--follow", "web"],
        ["docker", "compose", "-p", "szejo-demo-prod-1", "logs", "--no-log-prefix"]
        + ["--tail", "10", "web"],
    ]


def test_unknown_app_is_named(paths: SzejoPaths) -> None:
    with pytest.raises(HistoryError, match="no app called 'nope'"):
        history.logs(paths, "nope", "main", follow=False, build=True, lines=1)
