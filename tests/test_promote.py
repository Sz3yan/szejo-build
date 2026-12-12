from __future__ import annotations

import io
import json
import shutil
import socket
import subprocess
import urllib.request
from pathlib import Path

import pytest

from szejo import apps, audit, builder, previews, production, promote, router
from szejo.discovery import SzejoPaths, find_szejo_paths
from szejo.hostconfig import HostConfig
from szejo.previews import Runtime
from szejo.promote import PromoteError
from szejo.router import Route

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIG = HostConfig(suffix="build.example.internal", listen="192.0.2.10")
COMPOSE = "services:\n  web:\n    build: .\n    expose:\n      - '8080'\n"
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
    found = find_szejo_paths(root)
    apps.add_app(found, "octo/demo", name="demo")
    return found


def _branch(repo: Path, name: str) -> str:
    _git(repo, "checkout", "-q", "-B", name)
    (repo / "www" / "index.html").write_text(f"{name}\n", encoding="utf-8")
    _git(repo, "commit", "-q", "-am", name)
    sha = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "-q", "main")
    return sha


def _build_all(paths: SzejoPaths, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(builder, "docker_build", lambda app, commit, svc, log: "sha256:" + "c" * 64)
    apps.poll_once(paths)
    builder.build_pending(paths)


class Fake:
    def __init__(self) -> None:
        self.up: list[str] = []
        self.down: list[str] = []
        self.routes: list[Route] = []
        self.health = 200
        self.said: list[str] = []

    def runtime(self) -> Runtime:
        def route(_p: SzejoPaths, _c: HostConfig, routes: list[Route]) -> None:
            self.routes = routes

        return Runtime(
            up=lambda project, _file: self.up.append(project),
            down=self.down.append,
            route=route,
            check=lambda _url, _host: self.health,
            sleep=lambda _s: None,
            prepare=lambda: None,
            health_timeout=0,
        )

    def run(self, paths: SzejoPaths, branch: str, answer: str = "demo") -> int:
        return promote.promote(
            paths,
            CONFIG,
            "demo",
            branch,
            ask=lambda _prompt: answer,
            say=self.said.append,
            runtime=self.runtime(),
        )

    def back(self, paths: SzejoPaths, answer: str = "demo") -> int:
        return promote.rollback(
            paths,
            CONFIG,
            "demo",
            ask=lambda _prompt: answer,
            say=self.said.append,
            runtime=self.runtime(),
        )

    def live_target(self) -> str | None:
        return next(
            (r.target for r in self.routes if r.host == "demo.build.example.internal"), None
        )


def _actions(paths: SzejoPaths) -> list[str]:
    return [e["action"] for e in audit.read_events(audit.resolve_path(paths.root))]


def test_promote_shows_the_plan_asks_and_switches_production(
    remote: Path, paths: SzejoPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    sha = _branch(remote, "new-login")
    _build_all(paths, monkeypatch)
    fake = Fake()
    assert fake.run(paths, "new-login") == 0
    assert fake.said[0] == "promote demo  new-login → production"
    assert f"  commit    {sha[:7]}" in fake.said
    assert "  replaces  nothing yet, this is the first release" in fake.said
    assert fake.said[-1] == "live at http://demo.build.example.internal"
    assert fake.up == [production.project_name("demo", sha)]
    assert fake.live_target() == fake.up[0]
    assert not any(r.host.startswith("szejo-check.") for r in fake.routes)
    current = production.load(paths, "demo")["current"]
    assert current["commit"] == sha and current["approved_by"].endswith("on this host")
    assert _actions(paths) == [audit.DEPLOY_APPLIED, audit.RELEASE_HEALTHY]
    assert apps.status_lines(paths, CONFIG)[0].startswith(f"demo  live       {sha[:7]}")


def test_without_the_app_name_nothing_changes(
    remote: Path, paths: SzejoPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    _branch(remote, "new-login")
    _build_all(paths, monkeypatch)
    fake = Fake()
    assert fake.run(paths, "new-login", answer="yes") == 1
    assert fake.said[-1] == "not approved, nothing changed"
    assert fake.up == [] and production.load(paths, "demo")["current"] is None


def test_an_unhealthy_release_never_takes_traffic(
    remote: Path, paths: SzejoPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    _build_all(paths, monkeypatch)
    fake = Fake()
    assert fake.run(paths, "main") == 0
    live = fake.live_target()
    _branch(remote, "broken")
    _build_all(paths, monkeypatch)
    fake.health = 500
    assert fake.run(paths, "broken") == 1
    assert "/health gave 500, so production stays on the version it had" in fake.said
    assert fake.down == [fake.up[-1]]
    assert fake.live_target() == live
    assert _actions(paths)[-1] == audit.RELEASE_ROLLED_BACK


def test_a_second_promote_replaces_and_rollback_restores(
    remote: Path, paths: SzejoPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    _build_all(paths, monkeypatch)
    fake = Fake()
    fake.run(paths, "main")
    first = fake.live_target()
    _branch(remote, "v2")
    _build_all(paths, monkeypatch)
    assert fake.run(paths, "v2") == 0
    second = fake.live_target()
    assert first != second and fake.down == [first]
    assert any("replaces" in line and "(main, live since" in line for line in fake.said)
    assert fake.back(paths) == 0
    assert fake.live_target() == first
    assert fake.down == [first, second]
    state = production.load(paths, "demo")
    assert state["current"]["branch"] == "main" and state["previous"] == []
    assert _actions(paths)[-1] == audit.RELEASE_ROLLED_BACK
    with pytest.raises(PromoteError, match="no earlier release"):
        fake.back(paths)


def test_promoting_what_is_live_changes_nothing(
    remote: Path, paths: SzejoPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    _build_all(paths, monkeypatch)
    fake = Fake()
    fake.run(paths, "main")
    fake.said.clear()
    assert fake.run(paths, "main") == 0
    assert fake.said[0].endswith("is already live at http://demo.build.example.internal")
    assert len(fake.up) == 1


@pytest.mark.parametrize(
    ("branch", "message"),
    [("nope", "has no branch 'nope'"), ("main", "has not been built yet")],
)
def test_only_finished_builds_can_be_promoted(
    remote: Path, paths: SzejoPaths, branch: str, message: str
) -> None:
    apps.poll_once(paths)
    with pytest.raises(PromoteError, match=message):
        Fake().run(paths, branch)


def test_a_failed_build_cannot_be_promoted(
    remote: Path, paths: SzejoPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(source: Path, log: list[str]) -> dict[str, object]:
        raise builder.BuildError("no")

    monkeypatch.setattr(builder, "compose_config", broken)
    apps.poll_once(paths)
    builder.build_pending(paths)
    with pytest.raises(PromoteError, match="did not build"):
        Fake().run(paths, "main")


def test_approval_needs_a_person_at_the_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("demo\n"))
    with pytest.raises(PromoteError, match="a person at this terminal"):
        promote._ask_at_terminal("type demo to approve: ")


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


def _get(port: int, host: str) -> bytes:
    request = urllib.request.Request(f"http://127.0.0.1:{port}/", headers={"Host": host})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=5) as response:
        return bytes(response.read())


@pytest.mark.skipif(
    not _docker_has("busybox:1.37.0", router.ENVOY_IMAGE), reason="needs Docker and images"
)
def test_real_promote_serves_the_previewed_image_in_production(
    remote: Path, paths: SzejoPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    suffix = _free_port()
    monkeypatch.setattr(router, "CONTAINER", f"szejo-router-test-{suffix}")
    monkeypatch.setattr(router, "NETWORK", f"szejo-apps-test-{suffix}")
    monkeypatch.setattr(router, "ADMIN_PORT", _free_port())
    config = HostConfig(suffix="build.example.internal", listen="127.0.0.1", port=_free_port())
    _branch(remote, "new-login")
    apps.poll_once(paths)
    builder.build_pending(paths)
    projects: list[str] = []
    try:
        previews.sync(paths, config)
        projects += list(previews.load_registry(paths))
        said: list[str] = []
        code = promote.promote(
            paths, config, "demo", "new-login", ask=lambda _p: "demo", say=said.append
        )
        assert code == 0, said
        projects.append(production.load(paths, "demo")["current"]["project"])
        assert _get(config.port, "demo.build.example.internal") == b"new-login\n"
        assert _get(config.port, "new-login.demo.build.example.internal") == b"new-login\n"
        registry = json.loads(previews.registry_path(paths).read_text(encoding="utf-8"))
        assert len(registry["previews"]) == 2
    finally:
        for project in projects:
            subprocess.run(["docker", "compose", "-p", project, "down", "-v"], capture_output=True)
        subprocess.run(["docker", "rm", "-f", router.CONTAINER], capture_output=True)
        subprocess.run(["docker", "network", "rm", router.NETWORK], capture_output=True)
        for image in subprocess.run(
            ["docker", "images", "-q", "--filter", "label=szejo.app=demo"],
            capture_output=True,
            text=True,
        ).stdout.split():
            subprocess.run(["docker", "image", "rm", "-f", image], capture_output=True)
