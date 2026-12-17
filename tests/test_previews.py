from __future__ import annotations

import json
import shutil
import socket
import subprocess
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from szejo import apps, builder, metrics, previews, router
from szejo.discovery import SzejoPaths, find_szejo_paths
from szejo.hostconfig import HostConfig
from szejo.previews import Candidate, PreviewError, Runtime
from szejo.router import Route

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIG = HostConfig(suffix="build.example.internal", listen="192.0.2.10")
COMPOSE = (
    "services:\n"
    "  web:\n"
    "    build: .\n"
    "    container_name: fixed\n"
    "    ports:\n"
    "      - '8080:8080'\n"
    "  cache:\n"
    "    image: busybox:1.37.0\n"
    "    command: ['sleep', '3600']\n"
    "    ports:\n"
    "      - '6379:6379'\n"
)
DOCKERFILE = 'FROM busybox:1.37.0\nCOPY www /www\nCMD ["httpd", "-f", "-p", "8080", "-h", "/www"]\n'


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
    (repo / "www").mkdir(parents=True)
    _git(repo, "-c", "init.defaultBranch=main", "init", "-q")
    (repo / "compose.yaml").write_text(COMPOSE, encoding="utf-8")
    (repo / "Dockerfile").write_text(DOCKERFILE, encoding="utf-8")
    (repo / "www" / "health").write_text("ok\n", encoding="utf-8")
    (repo / "www" / "index.html").write_text("main\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "v1")
    monkeypatch.setenv(apps.GIT_BASE_ENV, base.as_uri())
    return repo


@pytest.fixture
def paths(tmp_path: Path) -> SzejoPaths:
    root = tmp_path / "host"
    root.mkdir()
    shutil.copytree(REPO_ROOT / ".szejo" / "schemas", root / ".szejo" / "schemas")
    return find_szejo_paths(root)


def _branch(repo: Path, name: str) -> str:
    _git(repo, "checkout", "-q", "-B", name)
    (repo / "www" / "index.html").write_text(f"{name}\n", encoding="utf-8")
    _git(repo, "commit", "-q", "-am", name)
    sha = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "-q", "main")
    return sha


def _built(paths: SzejoPaths, monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_build(app: str, commit: str, svc: builder.WebService, log: list[str]) -> str:
        return "sha256:" + "b" * 64

    monkeypatch.setattr(builder, "docker_build", fake_build)
    apps.poll_once(paths)
    builder.build_pending(paths)
    state = apps.load_state(paths, "demo")
    del state["branches"]["main"]
    apps.state_path(paths, "demo").write_text(json.dumps(state), encoding="utf-8")


class Fake:
    def __init__(self, health: int = 200) -> None:
        self.up: list[str] = []
        self.down: list[str] = []
        self.routes: list[Route] = []
        self.health = health
        self.files: dict[str, dict[str, Any]] = {}

    def runtime(self) -> Runtime:
        def up(project: str, file: Path) -> None:
            self.up.append(project)
            self.files[project] = json.loads(file.read_text(encoding="utf-8"))

        def route(_p: SzejoPaths, _c: HostConfig, routes: list[Route]) -> None:
            self.routes = routes

        return Runtime(
            up=up,
            down=self.down.append,
            route=route,
            check=lambda _url, _host: self.health,
            sleep=lambda _s: None,
            prepare=lambda: None,
            health_timeout=0,
        )


def _status(paths: SzejoPaths) -> str:
    return "\n".join(apps.status_lines(paths, CONFIG))


def test_each_branch_gets_a_routed_preview(
    remote: Path, paths: SzejoPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    apps.add_app(paths, "octo/demo", name="demo")
    _branch(remote, "new-login")
    _built(paths, monkeypatch)
    fake = Fake()
    lines = previews.sync(paths, CONFIG, fake.runtime())
    [project] = fake.up
    assert [r.host for r in fake.routes] == ["new-login.demo.build.example.internal"]
    assert fake.routes[0].target == project and fake.routes[0].port == 8080
    assert lines == [
        "demo  new-login  preview healthy  → http://new-login.demo.build.example.internal"
    ]
    assert "healthy ✓" in _status(paths)
    assert previews.sync(paths, CONFIG, fake.runtime()) == []
    assert fake.up == [project]


def test_runtime_config_uses_the_built_image_and_publishes_no_ports(
    remote: Path, paths: SzejoPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    apps.add_app(paths, "octo/demo", name="demo")
    sha = _branch(remote, "feature")
    _built(paths, monkeypatch)
    fake = Fake()
    previews.sync(paths, CONFIG, fake.runtime())
    [config] = fake.files.values()
    web, cache = config["services"]["web"], config["services"]["cache"]
    assert web["image"] == f"szejo-demo:{sha[:12]}" and web["pull_policy"] == "never"
    assert "build" not in web and "ports" not in web and "container_name" not in web
    assert "ports" not in cache
    assert web["networks"][router.NETWORK]["aliases"] == [fake.up[0]]
    assert config["networks"][router.NETWORK] == {"external": True, "name": router.NETWORK}


def test_only_the_three_newest_previews_run(
    remote: Path, paths: SzejoPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    apps.add_app(paths, "octo/demo", name="demo")
    for name in ("a", "b", "c", "d"):
        _branch(remote, name)
    _built(paths, monkeypatch)
    state = apps.load_state(paths, "demo")
    for index, name in enumerate(("a", "b", "c", "d")):
        state["branches"][name]["seen_at"] = f"2026-12-12T00:00:0{index}Z"
    apps.state_path(paths, "demo").write_text(json.dumps(state), encoding="utf-8")
    fake = Fake()
    previews.sync(paths, CONFIG, fake.runtime())
    assert sorted(r.host.split(".")[0] for r in fake.routes) == ["b", "c", "d"]
    assert "waiting: 3 previews max" in _status(paths)


def test_a_deleted_branch_loses_its_preview(
    remote: Path, paths: SzejoPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    apps.add_app(paths, "octo/demo", name="demo")
    _branch(remote, "gone")
    _built(paths, monkeypatch)
    fake = Fake()
    previews.sync(paths, CONFIG, fake.runtime())
    _git(remote, "branch", "-q", "-D", "gone")
    apps.poll_once(paths)
    lines = previews.sync(paths, CONFIG, fake.runtime())
    assert fake.down == fake.up
    assert fake.routes == []
    assert lines == ["demo  gone  preview removed"]
    assert previews.load_registry(paths) == {}


def test_an_unhealthy_preview_is_still_routed_and_says_so(
    remote: Path, paths: SzejoPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    apps.add_app(paths, "octo/demo", name="demo")
    _branch(remote, "slow")
    _built(paths, monkeypatch)
    fake = Fake(health=503)
    lines = previews.sync(paths, CONFIG, fake.runtime())
    assert "not healthy: /health gave 503" in lines[0]
    assert len(fake.routes) == 1
    assert "healthy ✗" in _status(paths)
    fake.health = 200
    assert previews.sync(paths, CONFIG, fake.runtime()) == ["demo  slow  preview healthy now"]


def test_a_failed_start_is_reported_and_not_routed(
    remote: Path, paths: SzejoPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    apps.add_app(paths, "octo/demo", name="demo")
    _branch(remote, "broken")
    _built(paths, monkeypatch)
    fake = Fake()
    runtime = fake.runtime()

    def refuse(project: str, file: Path) -> None:
        raise PreviewError("image szejo-demo is missing")

    runtime.up = refuse
    assert previews.sync(paths, CONFIG, runtime) == [
        "demo  broken  preview failed: image szejo-demo is missing"
    ]
    assert fake.routes == []
    assert "preview ✗" in _status(paths)


def test_bind_mounts_from_the_repo_are_refused(tmp_path: Path) -> None:
    candidate = Candidate("demo", "x", "x", "c" * 40, 80, "")
    saved = {
        "source": str(tmp_path),
        "config": {
            "services": {
                "web": {
                    "build": {"context": str(tmp_path)},
                    "volumes": [{"type": "bind", "source": str(tmp_path / "conf")}],
                }
            }
        },
    }
    with pytest.raises(PreviewError, match="mounts a folder from the repo"):
        previews.runtime_config(saved, "demo", "x", "c" * 40, candidate.project)


def test_project_names_do_not_collide() -> None:
    one = Candidate("a", "b-c", "b-c", "0" * 40, 80, "").project
    two = Candidate("a-b", "c", "c", "0" * 40, 80, "").project
    assert one != two
    long = Candidate("app", "x" * 80, "x" * 55, "0" * 40, 80, "").project
    assert len(long) <= 55


def test_router_files_route_each_host_and_send_the_rest_to_a_404(paths: SzejoPaths) -> None:
    routes = [Route("new-login.demo.build.example.internal", "p1", "p1", 8080)]
    router.write(paths, CONFIG, routes)
    directory = router.router_dir(paths)
    table = json.loads((directory / "routes.json").read_text(encoding="utf-8"))
    hosts = table["resources"][0]["virtual_hosts"]
    assert hosts[0]["domains"] == [
        "new-login.demo.build.example.internal",
        "new-login.demo.build.example.internal:80",
    ]
    assert hosts[-1]["domains"] == ["*"]
    cds = json.loads((directory / "clusters.json").read_text(encoding="utf-8"))
    assert cds["resources"][0]["name"] == "p1"
    assert (directory / "routes.json").stat().st_mode & 0o777 == 0o644


def _docker_has(*images: str) -> bool:
    if not shutil.which("docker"):
        return False
    if subprocess.run(["docker", "info"], capture_output=True, check=False).returncode != 0:
        return False
    for image in images:
        found = subprocess.run(["docker", "image", "inspect", image], capture_output=True)
        pulled = found.returncode == 0 or (
            subprocess.run(["docker", "pull", "-q", image], capture_output=True).returncode == 0
        )
        if not pulled:
            return False
    return True


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.mark.skipif(
    not _docker_has("busybox:1.37.0", router.ENVOY_IMAGE), reason="needs Docker and images"
)
def test_real_preview_answers_through_the_router(
    remote: Path, paths: SzejoPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    suffix = _free_port()
    monkeypatch.setattr(router, "CONTAINER", f"szejo-router-test-{suffix}")
    monkeypatch.setattr(router, "NETWORK", f"szejo-apps-test-{suffix}")
    monkeypatch.setattr(router, "ADMIN_PORT", _free_port())
    config = HostConfig(suffix="build.example.internal", listen="127.0.0.1", port=_free_port())
    apps.add_app(paths, "octo/demo", name="demo")
    _branch(remote, "new-login")
    apps.poll_once(paths)
    builder.build_pending(paths)
    try:
        lines = previews.sync(paths, config)
        assert any(line.startswith("demo  new-login  preview healthy") for line in lines), lines
        request = urllib.request.Request(
            f"http://127.0.0.1:{config.port}/",
            headers={"Host": "new-login.demo.build.example.internal"},
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(request, timeout=5) as response:
            assert response.read() == b"new-login\n"
        metrics.sample(paths)
        [project] = [p for p, e in previews.load_registry(paths).items() if e["branch"] != "main"]
        [record] = metrics.load_samples(paths, datetime.now(UTC) - timedelta(minutes=5))
        assert record["clusters"][project]["rq"] >= 2
        assert record["clusters"][project]["buckets"]
        assert record["containers"][project]["mem"] > 0
    finally:
        for project in previews.load_registry(paths):
            subprocess.run(
                ["docker", "compose", "-p", project, "down", "-v", "--rmi", "local"],
                capture_output=True,
            )
        subprocess.run(["docker", "rm", "-f", router.CONTAINER], capture_output=True)
        subprocess.run(["docker", "network", "rm", router.NETWORK], capture_output=True)
        for image in subprocess.run(
            ["docker", "images", "-q", "--filter", "label=szejo.app=demo"],
            capture_output=True,
            text=True,
        ).stdout.split():
            subprocess.run(["docker", "image", "rm", "-f", image], capture_output=True)
