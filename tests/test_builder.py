from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from szejo import apps, builder
from szejo.builder import BuildError
from szejo.discovery import SzejoPaths, find_szejo_paths
from szejo.hostconfig import HostConfig

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIG = HostConfig(suffix="build.example.internal", listen="192.0.2.10")
DUMMY = "".join(["gh", "p_", "Zx9Qw3Er7Ty1Ui5Op2As8Df4Gh6Jk0LmNbVc"])
COMPOSE = (
    "services:\n  web:\n    build: .\n    expose:\n      - '8080'\n  cache:\n    image: redis\n"
)
DOCKERFILE = "FROM scratch\nCOPY hello.txt /hello.txt\n"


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
    repo = base / "octo" / "demo"
    repo.mkdir(parents=True)
    _git(repo, "-c", "init.defaultBranch=main", "init", "-q")
    (repo / "compose.yaml").write_text(COMPOSE, encoding="utf-8")
    (repo / "Dockerfile").write_text(DOCKERFILE, encoding="utf-8")
    (repo / "hello.txt").write_text("hello\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "--author=t <t@example.com>", "-m", "v1")
    monkeypatch.setenv(apps.GIT_BASE_ENV, base.as_uri())
    return repo


@pytest.fixture
def paths(tmp_path: Path) -> SzejoPaths:
    root = tmp_path / "host"
    root.mkdir()
    shutil.copytree(REPO_ROOT / ".szejo" / "schemas", root / ".szejo" / "schemas")
    return find_szejo_paths(root)


@pytest.fixture
def fake_docker(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    built: list[str] = []

    def config(source: Path, log: list[str]) -> dict[str, Any]:
        assert (source / "compose.yaml").is_file()
        return {"services": {"web": {"build": {"context": str(source)}, "expose": ["8080"]}}}

    def build(app: str, commit: str, svc: builder.WebService, log: list[str]) -> str:
        built.append(commit)
        log.append("step 1/2 done")
        return "sha256:" + "a" * 64

    monkeypatch.setattr(builder, "compose_config", config)
    monkeypatch.setattr(builder, "docker_build", build)
    return built


def _watched(paths: SzejoPaths) -> apps.App:
    app = apps.add_app(paths, "octo/demo", name="demo")
    apps.poll_once(paths)
    return app


def test_each_new_commit_is_built_once(
    remote: Path, paths: SzejoPaths, fake_docker: list[str]
) -> None:
    _watched(paths)
    head = _git(remote, "rev-parse", "HEAD")
    [(app, branch, result)] = builder.build_pending(paths)
    assert (app, branch, result["status"]) == ("demo", "main", "built")
    assert result["image"] == f"szejo-demo:{head[:12]}"
    assert result["port"] == 8080
    assert fake_docker == [head]
    assert builder.build_pending(paths) == []
    log = builder.log_path(paths, "demo", head).read_text(encoding="utf-8")
    assert "secret scan: nothing found" in log and "step 1/2 done" in log
    assert builder.about(paths, "demo", head) == {"message": "v1", "author": "t"}
    assert builder.about(paths, "demo", "0" * 40) == {"message": None, "author": None}
    assert not (paths.szejo_dir / "state" / "demo" / "src" / head).exists()
    saved = json.loads(builder.compose_path(paths, "demo", head).read_text(encoding="utf-8"))
    assert saved["config"]["services"]["web"]["expose"] == ["8080"]
    assert "secrets ✓ build ✓" in "\n".join(apps.status_lines(paths, CONFIG))


def test_a_secret_blocks_the_build_and_the_value_never_lands_on_disk(
    remote: Path, paths: SzejoPaths, fake_docker: list[str]
) -> None:
    (remote / ".env").write_text(f"GITHUB_TOKEN={DUMMY}\n", encoding="utf-8")
    _git(remote, "add", ".env")
    _git(remote, "commit", "-q", "-m", "oops")
    _watched(paths)
    [(_, _, result)] = builder.build_pending(paths)
    assert result["status"] == "blocked"
    assert result["findings"] == [{"file": ".env", "line": 1, "rule": "github-pat"}]
    assert fake_docker == []
    for path in paths.szejo_dir.rglob("*"):
        if path.is_file():
            assert DUMMY not in path.read_text(encoding="utf-8", errors="ignore")
    assert "secrets ✗ blocked" in "\n".join(apps.status_lines(paths, CONFIG))


def test_a_branch_that_moved_is_not_built_from_the_new_commit(
    remote: Path, paths: SzejoPaths, fake_docker: list[str]
) -> None:
    app = _watched(paths)
    old = _git(remote, "rev-parse", "HEAD")
    (remote / "hello.txt").write_text("v2\n", encoding="utf-8")
    _git(remote, "commit", "-q", "-am", "v2")
    result = builder.build_commit(paths, app, "main", old)
    assert result["status"] == "failed"
    assert "moved to" in result["error"]
    assert fake_docker == []


def test_a_failed_build_is_recorded_with_its_log(
    remote: Path, paths: SzejoPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(source: Path, log: list[str]) -> dict[str, Any]:
        log.append("compose said no")
        raise BuildError("the compose file needs exactly one service with a build section")

    monkeypatch.setattr(builder, "compose_config", broken)
    _watched(paths)
    [(_, _, result)] = builder.build_pending(paths)
    assert result["status"] == "failed"
    head = _git(remote, "rev-parse", "HEAD")
    assert "compose said no" in builder.log_path(paths, "demo", head).read_text(encoding="utf-8")
    assert "build ✗" in "\n".join(apps.status_lines(paths, CONFIG))
    assert builder.build_pending(paths) == []


def test_watch_hook_prints_one_line_per_build(
    remote: Path, paths: SzejoPaths, fake_docker: list[str]
) -> None:
    _watched(paths)
    [line] = builder.watch_hook(paths)
    assert line.startswith("demo  main  ") and "built szejo-demo:" in line


def _config(services: dict[str, Any]) -> dict[str, Any]:
    return {"services": services}


def test_pick_web_service_reads_build_and_port(tmp_path: Path) -> None:
    (tmp_path / "web").mkdir()
    service = builder.pick_web_service(
        tmp_path,
        _config(
            {
                "web": {
                    "build": {
                        "context": str(tmp_path / "web"),
                        "dockerfile": "Containerfile",
                        "target": "prod",
                        "args": {"MODE": "prod", "EMPTY": None},
                    },
                    "ports": [{"target": 3000, "published": "3000"}],
                },
                "db": {"image": "postgres"},
            }
        ),
    )
    assert service == builder.WebService(
        "web", (tmp_path / "web").resolve(), "Containerfile", "prod", {"MODE": "prod"}, 3000
    )


@pytest.mark.parametrize(
    ("services", "message"),
    [
        ({"db": {"image": "postgres"}}, "found 0"),
        ({"a": {"build": "."}, "b": {"build": "."}}, "found 2"),
        ({"a": {"build": "/elsewhere", "expose": ["80"]}}, "inside the repo"),
        ({"a": {"build": "."}}, "expose"),
    ],
)
def test_pick_web_service_refuses_what_it_cannot_route(
    tmp_path: Path, services: dict[str, Any], message: str
) -> None:
    with pytest.raises(BuildError, match=message):
        builder.pick_web_service(tmp_path, _config(services))


def test_compose_file_must_exist(tmp_path: Path) -> None:
    with pytest.raises(BuildError, match="no compose.yaml"):
        builder.compose_file(tmp_path)


def _docker_works() -> bool:
    if not shutil.which("docker"):
        return False
    probe = subprocess.run(["docker", "info"], capture_output=True, check=False)
    return probe.returncode == 0


@pytest.mark.skipif(not _docker_works(), reason="needs a running Docker")
def test_real_build_tags_an_image(remote: Path, paths: SzejoPaths) -> None:
    _watched(paths)
    head = _git(remote, "rev-parse", "HEAD")
    [(_, _, result)] = builder.build_pending(paths)
    try:
        assert result["status"] == "built", result
        assert result["digest"].startswith("sha256:")
        assert result["service"] == "web"
    finally:
        subprocess.run(
            ["docker", "image", "rm", "-f", builder.image_ref("demo", head)],
            capture_output=True,
            check=False,
        )
