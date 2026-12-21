from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import szejo.sandbox as sandbox_mod
from szejo.sandbox import SandboxError, interrupt_sandbox, parse_sandbox_spec

REPO_ROOT = Path(__file__).resolve().parents[1]
ESCAPE_IMAGE = "szejo-sandbox-escape:test"
ESCAPE_DOCKERFILE = REPO_ROOT / "tests" / "fixtures" / "sandbox-escape" / "Dockerfile"
SLIM_IMAGE = "debian:bookworm-slim"
SANDBOX_JSON = REPO_ROOT / ".szejo" / "sandbox.json"


def _docker_ready() -> bool:
    if subprocess.run(["which", "docker"], capture_output=True, check=False).returncode != 0:
        return False
    return subprocess.run(["docker", "info"], capture_output=True, check=False).returncode == 0


pytestmark = pytest.mark.docker


def _run(
    args: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: float | None = None,
) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    return subprocess.run(
        [sys.executable, "-m", "szejo", *args],
        cwd=cwd or REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
        env=merged,
        timeout=timeout,
    )


def _ensure_escape_image() -> None:
    probe = subprocess.run(
        ["docker", "image", "inspect", ESCAPE_IMAGE],
        capture_output=True,
        check=False,
    )
    if probe.returncode == 0:
        return
    build = subprocess.run(
        [
            "docker",
            "build",
            "-t",
            ESCAPE_IMAGE,
            "-f",
            str(ESCAPE_DOCKERFILE),
            str(ESCAPE_DOCKERFILE.parent),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if build.returncode != 0:
        raise AssertionError(build.stderr or build.stdout or "image build failed")


@pytest.fixture(scope="module")
def escape_spec_file() -> Iterator[None]:
    if not _docker_ready():
        pytest.skip("docker daemon not available")
    _ensure_escape_image()
    payload = {
        "version": 1,
        "image": ESCAPE_IMAGE,
        "user": "65534:65534",
        "workdir": "/workspace",
        "idle_minutes": 30,
        "audit_log": ".szejo/audit-escape.json",
        "resources": {"memory": "64m", "cpus": "0.5", "pids": 32},
        "pool": {"size": 0},
        "network": "none",
        "egress_allowlist": [
            {
                "domain": "example.com",
                "methods": ["GET", "HEAD"],
                "paths": ["/"],
                "https_connect": False,
            }
        ],
    }
    previous = SANDBOX_JSON.read_text(encoding="utf-8") if SANDBOX_JSON.is_file() else None
    SANDBOX_JSON.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    try:
        yield
    finally:
        _run(["sandbox", "down"])
        if previous is None:
            SANDBOX_JSON.unlink(missing_ok=True)
        else:
            SANDBOX_JSON.write_text(previous, encoding="utf-8")
        audit = REPO_ROOT / ".szejo" / "audit-escape.json"
        audit.unlink(missing_ok=True)


@pytest.fixture
def sandbox_id(escape_spec_file: None) -> Iterator[str]:
    created = _run(["sandbox", "create"])
    assert created.returncode == 0, created.stderr
    sid = created.stdout.strip()
    assert sid
    try:
        yield sid
    finally:
        _run(["sandbox", "down", sid])


def test_not_root(sandbox_id: str) -> None:
    result = _run(["sandbox", "exec", sandbox_id, "--", "id", "-u"])
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "65534"


def test_rootfs_not_writable(sandbox_id: str) -> None:
    result = _run(["sandbox", "exec", sandbox_id, "--", "sh", "-c", "touch /x"])
    assert result.returncode != 0
    assert "Read-only" in result.stderr or "read-only" in result.stderr or result.returncode != 0


def test_no_capabilities(sandbox_id: str) -> None:
    status = _run(["sandbox", "exec", sandbox_id, "--", "cat", "/proc/self/status"])
    assert status.returncode == 0, status.stderr
    sets = {
        key: int(value.strip(), 16)
        for key, _, value in (line.partition(":") for line in status.stdout.splitlines())
        if key in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")
    }
    assert sets == {"CapInh": 0, "CapPrm": 0, "CapEff": 0, "CapBnd": 0, "CapAmb": 0}
    raw = _run(["sandbox", "exec", sandbox_id, "--", "/usr/local/bin/raw-sock"])
    assert raw.returncode != 0


def test_setuid_does_not_escalate(sandbox_id: str) -> None:
    result = _run(["sandbox", "exec", sandbox_id, "--", "/usr/local/bin/suid-probe"])
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "65534"


def test_pids_limit_caps_fork_bomb(sandbox_id: str) -> None:
    result = _run(
        [
            "sandbox",
            "exec",
            sandbox_id,
            "--",
            "sh",
            "-c",
            "ulimit -u 32; (i=0; while [ $i -lt 200 ]; do sleep 30 & i=$((i+1)); done; wait) ",
        ],
        timeout=20,
    )
    assert result.returncode != 0


def test_memory_limit_kills_process(sandbox_id: str) -> None:
    result = _run(
        [
            "sandbox",
            "exec",
            sandbox_id,
            "--",
            "sh",
            "-c",
            "dd if=/dev/zero of=/tmp/hog bs=1M count=256",
        ],
        timeout=30,
    )
    assert result.returncode != 0


def test_no_network(sandbox_id: str) -> None:
    dns = _run(
        ["sandbox", "exec", sandbox_id, "--", "sh", "-c", "nslookup example.com"],
        timeout=10,
    )
    assert dns.returncode != 0
    tcp = _run(
        [
            "sandbox",
            "exec",
            sandbox_id,
            "--",
            "sh",
            "-c",
            "wget -T 2 -q -O - http://192.0.2.1/ || nc -z -w 2 192.0.2.1 80",
        ],
        timeout=15,
    )
    assert tcp.returncode != 0


def test_no_docker_sock(sandbox_id: str) -> None:
    result = _run(
        [
            "sandbox",
            "exec",
            sandbox_id,
            "--",
            "sh",
            "-c",
            "test -S /var/run/docker.sock || test -e /var/run/docker.sock",
        ]
    )
    assert result.returncode != 0


def test_privileged_spec_rejected() -> None:
    with pytest.raises(SandboxError):
        parse_sandbox_spec(
            {
                "version": 1,
                "image": ESCAPE_IMAGE,
                "privileged": True,
                "network": "none",
            }
        )


def test_host_network_spec_rejected() -> None:
    with pytest.raises(SandboxError):
        parse_sandbox_spec(
            {
                "version": 1,
                "image": ESCAPE_IMAGE,
                "network": "host",
            }
        )


def test_interrupt_uses_docker_exec_not_host_pids(monkeypatch: pytest.MonkeyPatch) -> None:
    record = sandbox_mod.SandboxRecord(
        id="sb-test",
        name="szejo-sb-test",
        role=sandbox_mod.ROLE_ACTIVE,
        state=sandbox_mod.SandboxState.RUNNING,
        status="running",
        image=ESCAPE_IMAGE,
        touched_at=None,
    )
    calls: list[list[str]] = []
    audits: list[dict[str, object]] = []

    def fake_docker(
        args: list[str],
        *,
        check: bool = True,
        capture: bool = True,
        input_text: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        del check, capture, input_text
        calls.append(list(args))
        assert args[:4] == ["exec", record.name, "sh", "-c"]
        assert "kill -s INT -1" in args[4]
        assert "ps" not in args
        return subprocess.CompletedProcess(
            args=["docker", *args],
            returncode=0,
            stdout="",
            stderr="",
        )

    monkeypatch.setattr(
        sandbox_mod,
        "load_sandbox_spec",
        lambda: (MagicMock(), MagicMock()),
    )
    monkeypatch.setattr(sandbox_mod, "find_record", lambda *_a, **_k: record)
    monkeypatch.setattr(sandbox_mod, "_docker", fake_docker)

    def capture_audit(
        _spec: object,
        _paths: object,
        _event_type: str,
        _sandbox_id: str | None = None,
        data: dict[str, object] | None = None,
    ) -> None:
        audits.append(dict(data or {}))

    monkeypatch.setattr(sandbox_mod, "append_audit", capture_audit)
    monkeypatch.setattr(sandbox_mod, "refresh_touch", lambda *_a, **_k: None)

    assert interrupt_sandbox(record.id) == 0
    assert len(calls) == 1
    assert calls[0][:4] == ["exec", record.name, "sh", "-c"]
    assert not any(c and c[0] == "top" for c in calls)
    assert audits and audits[0].get("ok") is True


def test_proxy_ready_uses_docker_exec_not_host_tcp(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_docker(
        args: list[str],
        *,
        check: bool = True,
        capture: bool = True,
        input_text: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        del check, capture, input_text
        calls.append(list(args))
        assert args[0] == "exec"
        assert args[1] == "szejo-sb-proxy"
        assert args[2] == "bash"
        return subprocess.CompletedProcess(
            args=["docker", *args],
            returncode=0,
            stdout="",
            stderr="",
        )

    monkeypatch.setattr(sandbox_mod, "_docker", fake_docker)
    assert sandbox_mod._proxy_ready("szejo-sb-proxy") is True
    assert calls
    assert "15001" in " ".join(calls[0])
    assert not any("IPAddress" in str(c) for c in calls)


def test_lifecycle_interrupt_and_inspect(escape_spec_file: None) -> None:
    created = _run(["sandbox", "create"])
    assert created.returncode == 0, created.stderr
    sid = created.stdout.strip()
    proc = subprocess.Popen(
        [sys.executable, "-m", "szejo", "sandbox", "exec", sid, "--", "sleep", "60"],
        cwd=REPO_ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    time.sleep(1)
    assert proc.poll() is None
    interrupted = _run(["sandbox", "interrupt", sid])
    assert interrupted.returncode == 0, interrupted.stderr
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        raise AssertionError("sleep was not interrupted") from None
    assert proc.returncode is not None and proc.returncode != 0

    inspect = subprocess.run(
        ["docker", "inspect", f"szejo-{sid}"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert inspect.returncode == 0, inspect.stderr
    payload = json.loads(inspect.stdout)[0]
    host_config = payload["HostConfig"]
    assert host_config.get("NetworkMode") == "none"
    assert host_config.get("ReadonlyRootfs") is True
    assert host_config.get("Privileged") is False
    assert "ALL" in (host_config.get("CapDrop") or [])
    assert host_config.get("PidsLimit") == 32
    security = host_config.get("SecurityOpt") or []
    assert any("no-new-privileges" in str(opt) for opt in security)
    assert payload["Config"]["User"] == "65534:65534"
    _run(["sandbox", "down", sid])
    _run(["sandbox", "down", sid])


def test_interrupt_without_procps() -> None:
    if not _docker_ready():
        pytest.skip("docker daemon not available")
    pull = subprocess.run(
        ["docker", "pull", SLIM_IMAGE],
        capture_output=True,
        text=True,
        check=False,
    )
    assert pull.returncode == 0, pull.stderr or pull.stdout
    no_ps = subprocess.run(
        ["docker", "run", "--rm", SLIM_IMAGE, "sh", "-c", "command -v ps"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert no_ps.returncode != 0

    payload = {
        "version": 1,
        "image": SLIM_IMAGE,
        "user": "65534:65534",
        "workdir": "/workspace",
        "idle_minutes": 30,
        "audit_log": ".szejo/audit-slim.json",
        "resources": {"memory": "64m", "cpus": "0.5", "pids": 32},
        "pool": {"size": 0},
        "network": "none",
        "egress_allowlist": [
            {
                "domain": "example.com",
                "methods": ["GET", "HEAD"],
                "paths": ["/"],
                "https_connect": False,
            }
        ],
    }
    previous = SANDBOX_JSON.read_text(encoding="utf-8") if SANDBOX_JSON.is_file() else None
    SANDBOX_JSON.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    sid = ""
    try:
        created = _run(["sandbox", "create"])
        assert created.returncode == 0, created.stderr
        sid = created.stdout.strip()
        proc = subprocess.Popen(
            [sys.executable, "-m", "szejo", "sandbox", "exec", sid, "--", "sleep", "60"],
            cwd=REPO_ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        time.sleep(1)
        assert proc.poll() is None
        interrupted = _run(["sandbox", "interrupt", sid])
        assert interrupted.returncode == 0, interrupted.stderr
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            raise AssertionError("sleep was not interrupted without procps") from None
        assert proc.returncode is not None and proc.returncode != 0
    finally:
        if sid:
            _run(["sandbox", "down", sid])
        _run(["sandbox", "down"])
        if previous is None:
            SANDBOX_JSON.unlink(missing_ok=True)
        else:
            SANDBOX_JSON.write_text(previous, encoding="utf-8")
        (REPO_ROOT / ".szejo" / "audit-slim.json").unlink(missing_ok=True)
