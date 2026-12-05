from __future__ import annotations

import json
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from szejo.sandbox import (
    EGRESS_NETWORK,
    SandboxError,
    load_sandbox_spec,
    network_name,
    parse_sandbox_spec,
    proxy_name,
    sync_egress_audit,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SANDBOX_JSON = REPO_ROOT / ".szejo" / "sandbox.json"
AUDIT_PATH = REPO_ROOT / ".szejo" / "audit-egress.json"
UPSTREAM_NAME = "szejo-egress-upstream"
UPSTREAM_ALIAS = "upstream.example.com"
EGRESS_DOCKERFILE = REPO_ROOT / "tests" / "fixtures" / "sandbox-egress" / "Dockerfile"
NGINX_CONF = REPO_ROOT / "tests" / "fixtures" / "sandbox-egress" / "nginx.conf"
EGRESS_IMAGE = "szejo-sandbox-egress:test"
NGINX_IMAGE = "nginx:1.27.3-alpine"

pytestmark = pytest.mark.docker


def _docker_ready() -> bool:
    if subprocess.run(["which", "docker"], capture_output=True, check=False).returncode != 0:
        return False
    return subprocess.run(["docker", "info"], capture_output=True, check=False).returncode == 0


def _run(
    args: list[str],
    *,
    timeout: float | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "szejo", *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


def _docker(args: list[str], check: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", *args],
        capture_output=True,
        text=True,
        check=check,
    )


def _ensure_images() -> None:
    for image in (NGINX_IMAGE, "envoyproxy/envoy:v1.31.5"):
        probe = _docker(["image", "inspect", image])
        if probe.returncode == 0:
            continue
        pull = _docker(["pull", image])
        assert pull.returncode == 0, pull.stderr or pull.stdout
    probe = _docker(["image", "inspect", EGRESS_IMAGE])
    if probe.returncode == 0:
        return
    build = _docker(
        [
            "build",
            "-t",
            EGRESS_IMAGE,
            "-f",
            str(EGRESS_DOCKERFILE),
            str(EGRESS_DOCKERFILE.parent),
        ]
    )
    assert build.returncode == 0, build.stderr or build.stdout


def _rule(
    domain: str = UPSTREAM_ALIAS,
    methods: list[str] | None = None,
    paths: list[str] | None = None,
    https_connect: bool = False,
) -> dict[str, object]:
    return {
        "domain": domain,
        "methods": methods or ["GET", "HEAD"],
        "paths": paths or ["/get"],
        "https_connect": https_connect,
    }


def _egress_spec() -> dict[str, object]:
    return {
        "version": 1,
        "image": EGRESS_IMAGE,
        "user": "65534:65534",
        "workdir": "/workspace",
        "idle_minutes": 30,
        "audit_log": ".szejo/audit-egress.json",
        "resources": {"memory": "128m", "cpus": "0.5", "pids": 64},
        "pool": {"size": 0},
        "network": "egress-proxy",
        "egress_allowlist": [
            _rule(
                methods=["GET", "HEAD"],
                paths=["/get", "/gone"],
                https_connect=True,
            ),
        ],
    }


def _read_audit() -> list[dict[str, object]]:
    if not AUDIT_PATH.is_file():
        return []
    events: list[dict[str, object]] = []
    for line in AUDIT_PATH.read_text(encoding="utf-8").splitlines():
        if line.strip():
            events.append(json.loads(line))
    return events


def _egress_events(sandbox_id: str) -> list[dict[str, object]]:
    return [
        event
        for event in _read_audit()
        if event.get("sandbox_id") == sandbox_id
        and str(event.get("type", "")).startswith("sandbox.egress.")
    ]


def _curl(
    sandbox_id: str,
    curl_args: list[str],
    timeout: float = 20,
) -> subprocess.CompletedProcess[str]:
    return _run(
        ["sandbox", "exec", sandbox_id, "--", "curl", "-sS", *curl_args],
        timeout=timeout,
    )


@pytest.fixture(scope="module")
def egress_env() -> Iterator[str]:
    if not _docker_ready():
        pytest.fail("docker daemon not available")
    _ensure_images()
    previous = SANDBOX_JSON.read_text(encoding="utf-8") if SANDBOX_JSON.is_file() else None
    if AUDIT_PATH.exists():
        AUDIT_PATH.unlink()
    SANDBOX_JSON.write_text(json.dumps(_egress_spec(), indent=2) + "\n", encoding="utf-8")
    _docker(["rm", "-f", UPSTREAM_NAME], check=False)
    _docker(["network", "inspect", EGRESS_NETWORK], check=False)
    create_net = _docker(
        [
            "network",
            "create",
            "--label",
            "szejo.sandbox=1",
            "--label",
            "szejo.sandbox.role=egress",
            EGRESS_NETWORK,
        ]
    )
    if create_net.returncode != 0 and "already exists" not in (create_net.stderr or ""):
        assert create_net.returncode == 0, create_net.stderr
    upstream = _docker(
        [
            "run",
            "-d",
            "--name",
            UPSTREAM_NAME,
            "--network",
            EGRESS_NETWORK,
            "--network-alias",
            UPSTREAM_ALIAS,
            "--mount",
            f"type=bind,src={NGINX_CONF},dst=/etc/nginx/conf.d/default.conf,ro=true",
            NGINX_IMAGE,
        ]
    )
    assert upstream.returncode == 0, upstream.stderr
    created = _run(["sandbox", "create"])
    assert created.returncode == 0, created.stderr
    sandbox_id = created.stdout.strip()
    assert sandbox_id
    try:
        yield sandbox_id
    finally:
        _run(["sandbox", "down", sandbox_id])
        _run(["sandbox", "down", sandbox_id])
        _docker(["rm", "-f", UPSTREAM_NAME], check=False)
        if previous is None:
            SANDBOX_JSON.unlink(missing_ok=True)
        else:
            SANDBOX_JSON.write_text(previous, encoding="utf-8")


def test_allowed_http_get_succeeds(egress_env: str) -> None:
    result = _curl(
        egress_env,
        ["-w", "\n%{http_code}", f"http://{UPSTREAM_ALIAS}/get"],
    )
    assert result.returncode == 0, result.stderr
    body, _, code = result.stdout.strip().rpartition("\n")
    assert body.strip() == "ok"
    assert code == "200"
    events = _egress_events(egress_env)
    assert any(
        e.get("type") == "sandbox.egress.allow"
        and (e.get("data") or {}).get("decision") == "allow"
        and (e.get("data") or {}).get("method") == "GET"
        and str((e.get("data") or {}).get("host", "")).startswith(UPSTREAM_ALIAS)
        for e in events
    )


def test_allowed_upstream_404_logged_as_allow(egress_env: str) -> None:
    before = len(_egress_events(egress_env))
    result = _curl(
        egress_env,
        ["-o", "/dev/null", "-w", "%{http_code}", f"http://{UPSTREAM_ALIAS}/gone"],
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "404"
    events = _egress_events(egress_env)[before:]
    assert any(
        e.get("type") == "sandbox.egress.allow"
        and (e.get("data") or {}).get("decision") == "allow"
        and (e.get("data") or {}).get("response_code") == 404
        and (e.get("data") or {}).get("path") == "/gone"
        for e in events
    )


def test_proxy_hardening(egress_env: str) -> None:
    inspect = _docker(["inspect", proxy_name(egress_env)])
    assert inspect.returncode == 0, inspect.stderr
    payload = json.loads(inspect.stdout)[0]
    host_config = payload["HostConfig"]
    assert host_config.get("ReadonlyRootfs") is True
    assert host_config.get("Privileged") is False
    assert "ALL" in (host_config.get("CapDrop") or [])
    assert host_config.get("CapAdd") in (None, [], [""])
    security = host_config.get("SecurityOpt") or []
    assert any("no-new-privileges" in str(opt) for opt in security)
    assert host_config.get("PidsLimit") == 64
    assert int(host_config.get("Memory") or 0) > 0
    assert int(host_config.get("NanoCpus") or 0) > 0
    assert payload["Config"]["User"] == "101:101"
    mounts = payload.get("Mounts") or []
    config_mounts = [m for m in mounts if m.get("Destination") == "/etc/envoy/envoy.json"]
    assert config_mounts
    assert config_mounts[0].get("RW") is False


def test_disallowed_method_denied(egress_env: str) -> None:
    before = len(_egress_events(egress_env))
    result = _curl(
        egress_env,
        ["-o", "/dev/null", "-w", "%{http_code}", "-X", "POST", f"http://{UPSTREAM_ALIAS}/get"],
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "403"
    events = _egress_events(egress_env)[before:]
    assert any(e.get("type") == "sandbox.egress.deny" for e in events)


def test_disallowed_path_denied(egress_env: str) -> None:
    before = len(_egress_events(egress_env))
    result = _curl(
        egress_env,
        ["-o", "/dev/null", "-w", "%{http_code}", f"http://{UPSTREAM_ALIAS}/secret"],
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "403"
    events = _egress_events(egress_env)[before:]
    assert any(e.get("type") == "sandbox.egress.deny" for e in events)


def test_disallowed_host_denied(egress_env: str) -> None:
    before = len(_egress_events(egress_env))
    result = _curl(
        egress_env,
        ["-o", "/dev/null", "-w", "%{http_code}", "http://deny.example.com/get"],
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "403"
    events = _egress_events(egress_env)[before:]
    assert any(
        e.get("type") == "sandbox.egress.deny"
        and "deny.example.com" in str((e.get("data") or {}).get("host", ""))
        for e in events
    )


def test_direct_tcp_bypass_fails(egress_env: str) -> None:
    inspect = _docker(["inspect", UPSTREAM_NAME])
    assert inspect.returncode == 0
    networks = json.loads(inspect.stdout)[0]["NetworkSettings"]["Networks"]
    ip = networks[EGRESS_NETWORK]["IPAddress"]
    assert ip
    result = _run(
        [
            "sandbox",
            "exec",
            egress_env,
            "--",
            "curl",
            "-sS",
            "--noproxy",
            "*",
            "-m",
            "3",
            f"http://{ip}/get",
        ],
        timeout=15,
    )
    assert result.returncode != 0


def test_dns_outside_fails(egress_env: str) -> None:
    result = _run(
        [
            "sandbox",
            "exec",
            egress_env,
            "--",
            "sh",
            "-c",
            "getent hosts example.com || nslookup example.com || wget -q -O - http://1.1.1.1/",
        ],
        timeout=15,
    )
    assert result.returncode != 0


def test_connect_disallowed_host_denied(egress_env: str) -> None:
    before = len(_egress_events(egress_env))
    result = _curl(
        egress_env,
        ["-o", "/dev/null", "-w", "%{http_code}", "-m", "5", "https://deny.example.com/"],
        timeout=20,
    )
    assert result.stdout.strip() == "403" or result.returncode != 0
    spec, paths = load_sandbox_spec()
    sync_egress_audit(spec, paths, egress_env)
    events = _egress_events(egress_env)[before:]
    assert any(
        e.get("type") == "sandbox.egress.deny" and (e.get("data") or {}).get("method") == "CONNECT"
        for e in events
    )


def test_proxy_down_means_no_egress(egress_env: str) -> None:
    stopped = _docker(["stop", proxy_name(egress_env)])
    assert stopped.returncode == 0, stopped.stderr
    try:
        result = _curl(
            egress_env,
            ["-m", "3", f"http://{UPSTREAM_ALIAS}/get"],
            timeout=15,
        )
        assert result.returncode != 0
    finally:
        started = _docker(["start", proxy_name(egress_env)])
        assert started.returncode == 0, started.stderr
        time.sleep(1)


def test_star_domain_rejected_at_parse() -> None:
    with pytest.raises(SandboxError, match=r"\*|refused"):
        parse_sandbox_spec(
            {
                "version": 1,
                "image": EGRESS_IMAGE,
                "network": "egress-proxy",
                "egress_allowlist": [_rule(domain="*")],
            }
        )


def test_down_removes_network_and_proxy(egress_env: str) -> None:
    created = _run(["sandbox", "create"])
    assert created.returncode == 0, created.stderr
    sid = created.stdout.strip()
    net = network_name(sid)
    proxy = proxy_name(sid)
    assert _docker(["inspect", proxy]).returncode == 0
    assert _docker(["network", "inspect", net]).returncode == 0
    first = _run(["sandbox", "down", sid])
    assert first.returncode == 0, first.stderr
    second = _run(["sandbox", "down", sid])
    assert second.returncode == 0, second.stderr
    assert _docker(["inspect", proxy]).returncode != 0
    assert _docker(["network", "inspect", net]).returncode != 0
