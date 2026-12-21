from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path

import pytest

from szejo import apps, router
from szejo.cli import main

REPO_ROOT = Path(__file__).resolve().parents[1]
APP = "szstory"
SUFFIX = "build.example.internal"
COMPOSE = "services:\n  web:\n    build: .\n    expose:\n      - '8080'\n"
DOCKERFILE = (
    'FROM busybox:1.37.0\nCOPY www /www\nCMD ["httpd", "-f", "-v", "-p", "8080", "-h", "/www"]\n'
)

pytestmark = pytest.mark.docker


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class Story:
    def __init__(self, host: Path, remote: Path, port: int, capfd: pytest.CaptureFixture[str]):
        self.host = host
        self.remote = remote
        self.port = port
        self.capfd = capfd

    def run(self, *argv: str, typed: str | None = None) -> tuple[int, str]:
        self.capfd.readouterr()
        if typed is None:
            code = main(list(argv))
        else:
            code = self._at_terminal(list(argv), typed)
        out = self.capfd.readouterr()
        return code, out.out + out.err

    def _at_terminal(self, argv: list[str], typed: str) -> int:
        primary, secondary = os.openpty()
        os.write(primary, f"{typed}\n".encode())
        terminal = os.fdopen(secondary, "r", encoding="utf-8")
        try:
            with pytest.MonkeyPatch.context() as patch:
                patch.setattr("sys.stdin", terminal)
                return main(argv)
        finally:
            terminal.close()
            os.close(primary)

    def push(self, branch: str, page: str, *, health: bool = True, extra: str = "") -> None:
        _git(self.remote, "checkout", "-q", "-B", branch)
        (self.remote / "www" / "index.html").write_text(f"{page}\n", encoding="utf-8")
        health_file = self.remote / "www" / "health"
        if health:
            health_file.write_text("ok\n", encoding="utf-8")
        else:
            health_file.unlink(missing_ok=True)
        if extra:
            (self.remote / "config.env").write_text(extra, encoding="utf-8")
        _git(self.remote, "add", "-A")
        _git(self.remote, "commit", "-q", "-m", branch)
        _git(self.remote, "checkout", "-q", "main")

    def get(self, host: str, path: str = "/") -> tuple[int, str]:
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", headers={"Host": host}
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(request, timeout=5) as response:
                return int(response.status), response.read().decode().strip()
        except urllib.error.HTTPError as exc:
            return int(exc.code), ""

    def production(self) -> str:
        return self.get(f"{APP}.{SUFFIX}")[1]


def _docker_ready() -> bool:
    if not shutil.which("docker") or not shutil.which("gitleaks"):
        return False
    return subprocess.run(["docker", "info"], capture_output=True, check=False).returncode == 0


def _remove_everything() -> None:
    projects = subprocess.run(
        ["docker", "ps", "-aq", "--filter", f"name=szejo-{APP}-"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.split()
    if projects:
        subprocess.run(["docker", "rm", "-f", *projects], capture_output=True, check=False)
    subprocess.run(["docker", "rm", "-f", router.CONTAINER], capture_output=True, check=False)
    for network in subprocess.run(
        ["docker", "network", "ls", "-q", "--filter", f"name={APP}"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.split():
        subprocess.run(["docker", "network", "rm", network], capture_output=True, check=False)
    subprocess.run(["docker", "network", "rm", router.NETWORK], capture_output=True, check=False)
    images = subprocess.run(
        ["docker", "images", "-q", "--filter", f"label=szejo.app={APP}"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.split()
    if images:
        subprocess.run(["docker", "image", "rm", "-f", *images], capture_output=True, check=False)


@pytest.fixture
def story(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> Iterator[Story]:
    if not _docker_ready():
        pytest.fail("the story needs Docker and gitleaks; run scripts/cloud-setup first")
    tag = _free_port()
    monkeypatch.setattr(router, "CONTAINER", f"szejo-router-story-{tag}")
    monkeypatch.setattr(router, "NETWORK", f"szejo-apps-story-{tag}")
    monkeypatch.setattr(router, "ADMIN_PORT", _free_port())
    base = tmp_path / "remotes"
    remote = base / "octo" / APP
    (remote / "www").mkdir(parents=True)
    _git(remote, "-c", "init.defaultBranch=main", "init", "-q")
    (remote / "compose.yaml").write_text(COMPOSE, encoding="utf-8")
    (remote / "Dockerfile").write_text(DOCKERFILE, encoding="utf-8")
    (remote / "www" / "health").write_text("ok\n", encoding="utf-8")
    (remote / "www" / "index.html").write_text("hello from main\n", encoding="utf-8")
    _git(remote, "add", ".")
    _git(remote, "commit", "-q", "-m", "first version")
    monkeypatch.setenv(apps.GIT_BASE_ENV, base.as_uri())
    host = tmp_path / "host"
    shutil.copytree(REPO_ROOT / ".szejo" / "schemas", host / ".szejo" / "schemas")
    monkeypatch.chdir(host)
    try:
        yield Story(host, remote, _free_port(), capfd)
    finally:
        _remove_everything()


def test_push_preview_promote_refuse_rollback_and_look_back(story: Story) -> None:
    code, out = story.run(
        "init", "--suffix", SUFFIX, "--listen", "127.0.0.1", "--port", str(story.port)
    )
    assert "loopback works on this host only" in out, out
    assert code == 1, out
    assert (story.host / ".szejo" / "build.json").is_file()

    code, out = story.run("add", f"octo/{APP}")
    assert code == 0, out
    assert f"http://{APP}.{SUFFIX}:{story.port}" in out

    code, out = story.run("watch", "--once")
    assert code == 0, out
    assert "preview healthy" in out, out
    assert story.get(f"main.{APP}.{SUFFIX}") == (200, "hello from main")

    code, out = story.run("promote", APP, "main", typed=APP)
    assert code == 0, out
    assert "this is the first release" in out
    assert story.production() == "hello from main"

    story.push("new-login", "hello from new-login")
    code, out = story.run("watch", "--once")
    assert code == 0, out
    assert story.get(f"new-login.{APP}.{SUFFIX}") == (200, "hello from new-login")
    assert story.production() == "hello from main"

    code, out = story.run("promote", APP, "new-login", typed=APP)
    assert code == 0, out
    assert story.production() == "hello from new-login"

    story.push("broken", "no health page", health=False)
    code, out = story.run("watch", "--once")
    assert re.search(r"broken\s+preview not healthy: /health gave 404", out), out
    code, out = story.run("promote", APP, "broken", typed=APP)
    assert code == 1, out
    assert "production stays on the version it had" in out
    assert story.production() == "hello from new-login"

    code, out = story.run("promote", APP, "main", typed="yes")
    assert code == 1, out
    assert "not approved, nothing changed" in out
    assert story.production() == "hello from new-login"

    token = "".join(["ghp_", "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"])
    story.push("leaky", "has a token", extra=f"GITHUB_TOKEN={token}\n")
    code, out = story.run("watch", "--once")
    assert re.search(r"leaky\s+.*secret", out), out
    assert story.get(f"leaky.{APP}.{SUFFIX}")[0] == 404
    assert token not in out

    code, out = story.run("rollback", APP, typed=APP)
    assert code == 0, out
    assert story.production() == "hello from main"

    for _ in range(9):
        story.get(f"{APP}.{SUFFIX}")
    for _ in range(3):
        story.get(f"{APP}.{SUFFIX}", "/missing")
    code, out = story.run("watch", "--once")
    assert code == 0, out
    code, out = story.run("metrics", APP, "--since", "30m")
    assert code == 0, out
    production_line = next(line for line in out.splitlines() if "production" in line)
    requests = int(re.search(r"req\s+(\d+)", production_line).group(1))  # type: ignore[union-attr]
    assert requests >= 12, out

    code, out = story.run("deploys", APP)
    assert code == 0, out
    actions = [line.split("  ")[1].strip() for line in out.splitlines() if " UTC  " in line]
    assert actions[0] == "rolled back"
    assert "refused" in actions
    assert actions.count("live") == 2
    assert "history is intact ✓" in out

    code, out = story.run("logs", APP, "-n", "20")
    assert code == 0, out
    assert "response:404" in out

    code, out = story.run("logs", APP, "broken", "--build")
    assert code == 0, out
    assert "secret scan: nothing found" in out
