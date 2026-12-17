from __future__ import annotations

import contextlib
import hashlib
import json
import re
import secrets
import subprocess
import sys
import time
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from shutil import which
from typing import Any

from szejo import audit
from szejo.discovery import SzejoDiscoveryError, SzejoPaths, find_szejo_paths
from szejo.egress import (
    ENVOY_IMAGE,
    PROXY_LISTEN_PORT,
    EgressError,
    EgressRule,
    access_log_to_audit_data,
    parse_egress_allowlist,
    render_envoy_config,
)
from szejo.vault_ref import Resolver, Secret, VaultRef, VaultRefError, parse_ref, resolve_all

LABEL_MANAGED = "szejo.sandbox"
LABEL_ID = "szejo.sandbox.id"
LABEL_ROLE = "szejo.sandbox.role"
LABEL_REPO = "szejo.sandbox.repo"
TOUCH_NAME = ".szejo-sandbox-touch"
ROLE_ACTIVE = "active"
ROLE_WARM = "warm"
ROLE_PROXY = "proxy"
KEEPALIVE_CMD = ["sh", "-c", "while true; do sleep 86400; done"]
SECRET_NAME = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
USER_PATTERN = re.compile(r"^([1-9][0-9]*):([0-9]+)$")
WORKDIR_PATTERN = re.compile(r"^/[A-Za-z0-9/_.-]*$")
EGRESS_NETWORK = "szejo-egress"
NETWORK_NONE = "none"
NETWORK_EGRESS_PROXY = "egress-proxy"


class SandboxError(Exception):
    pass


class SandboxNotFound(SandboxError):
    pass


class SandboxState(StrEnum):
    CREATING = "creating"
    RUNNING = "running"
    IDLE = "idle"
    STOPPED = "stopped"
    REMOVED = "removed"


@dataclass(frozen=True)
class SandboxResources:
    memory: str
    cpus: str
    pids: int


@dataclass(frozen=True)
class SandboxPoolSpec:
    size: int


@dataclass(frozen=True)
class SandboxSpec:
    version: int
    image: str
    user: str
    workdir: str
    idle_minutes: int
    audit_log: str
    resources: SandboxResources
    pool: SandboxPoolSpec
    network: str
    egress_allowlist: tuple[EgressRule, ...]
    secrets: tuple[tuple[str, VaultRef], ...] = ()


@dataclass(frozen=True)
class ExecResult:
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False


@dataclass(frozen=True)
class SandboxRecord:
    id: str
    name: str
    role: str
    state: SandboxState
    status: str
    image: str
    touched_at: datetime | None


def _require_docker() -> None:
    if which("docker") is None:
        raise SandboxError("required tool not found on PATH: docker")
    probe = subprocess.run(
        ["docker", "info"],
        capture_output=True,
        text=True,
        check=False,
    )
    if probe.returncode != 0:
        raise SandboxError("docker daemon is not reachable")


def _docker(
    args: list[str],
    *,
    check: bool = True,
    capture: bool = True,
    input_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    _require_docker()
    result = subprocess.run(
        ["docker", *args],
        capture_output=capture,
        text=True,
        input=input_text,
        check=False,
    )
    if check and result.returncode != 0:
        err = (result.stderr or result.stdout or "docker command failed").strip()
        raise SandboxError(err)
    return result


def _stable_repo_token(root: Path) -> str:
    digest = hashlib.sha256(str(root.resolve()).encode("utf-8")).hexdigest()[:12]
    return f"r{digest}"


def container_name(sandbox_id: str) -> str:
    return f"szejo-{sandbox_id}"


def volume_name(sandbox_id: str) -> str:
    return f"szejo-{sandbox_id}-ws"


def network_name(sandbox_id: str) -> str:
    return f"szejo-{sandbox_id}-net"


def proxy_name(sandbox_id: str) -> str:
    return f"szejo-{sandbox_id}-proxy"


def new_sandbox_id() -> str:
    return "sb-" + secrets.token_hex(6)


def _parse_user(user: str) -> str:
    match = USER_PATTERN.fullmatch(user.strip())
    if match is None:
        raise SandboxError("sandbox spec user must be numeric uid:gid with uid != 0")
    return f"{match.group(1)}:{match.group(2)}"


def _parse_workdir(workdir: str) -> str:
    value = workdir.strip()
    if ".." in value or not WORKDIR_PATTERN.fullmatch(value):
        raise SandboxError(
            "sandbox spec workdir must be an absolute path of [A-Za-z0-9/_.-] without '..'"
        )
    return value


def _as_dict(data: Any, path: str) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise SandboxError(f"expected JSON object at {path}")
    return data


def _as_str(data: Any, field: str) -> str:
    if not isinstance(data, str) or not data.strip():
        raise SandboxError(f"sandbox spec field {field!r} must be a non-empty string")
    return data.strip()


def _as_int(data: Any, field: str, *, minimum: int | None = None) -> int:
    if isinstance(data, bool) or not isinstance(data, int):
        raise SandboxError(f"sandbox spec field {field!r} must be an integer")
    if minimum is not None and data < minimum:
        raise SandboxError(f"sandbox spec field {field!r} must be >= {minimum}")
    return data


def _as_float_str(data: Any, field: str) -> str:
    if isinstance(data, bool):
        raise SandboxError(f"sandbox spec field {field!r} must be a number or string")
    if isinstance(data, int | float):
        if data <= 0:
            raise SandboxError(f"sandbox spec field {field!r} must be > 0")
        return str(data)
    if isinstance(data, str) and data.strip():
        return data.strip()
    raise SandboxError(f"sandbox spec field {field!r} must be a number or string")


def _refuse_weak(raw: dict[str, Any]) -> None:
    if raw.get("privileged") is True:
        raise SandboxError("sandbox spec refuses privileged=true")
    if raw.get("read_only") is False:
        raise SandboxError("sandbox spec refuses read_only=false")
    network = raw.get("network", NETWORK_NONE)
    if network not in {NETWORK_NONE, NETWORK_EGRESS_PROXY}:
        raise SandboxError(
            "sandbox spec network must be 'none' or 'egress-proxy' "
            "(host/bridge and other modes are refused)"
        )
    if raw.get("cap_add"):
        raise SandboxError("sandbox spec refuses cap_add")
    for key in ("pid", "ipc", "uts"):
        if raw.get(key) == "host":
            raise SandboxError(f"sandbox spec refuses {key}=host")
    mounts = raw.get("mounts") or raw.get("binds") or raw.get("host_mounts")
    if mounts:
        raise SandboxError("sandbox spec refuses host mounts")
    security_opt = raw.get("security_opt") or raw.get("security-opt") or []
    if isinstance(security_opt, str):
        security_opt = [security_opt]
    for opt in security_opt:
        text = str(opt).lower()
        if "unconfined" in text or text == "seccomp=unconfined":
            raise SandboxError("sandbox spec refuses unconfined seccomp/apparmor")
    if raw.get("docker_socket") or raw.get("docker.sock"):
        raise SandboxError("sandbox spec refuses docker.sock access")


def parse_sandbox_spec(raw: dict[str, Any]) -> SandboxSpec:
    data = _as_dict(raw, "sandbox spec")
    _refuse_weak(data)
    version = _as_int(data.get("version"), "version", minimum=1)
    if version != 1:
        raise SandboxError(f"unsupported sandbox spec version: {version}")
    image = _as_str(data.get("image"), "image")
    user = _parse_user(_as_str(data.get("user", "65534:65534"), "user"))
    workdir = _parse_workdir(_as_str(data.get("workdir", "/workspace"), "workdir"))
    idle_minutes = _as_int(data.get("idle_minutes", 30), "idle_minutes", minimum=0)
    audit_log = _as_str(data.get("audit_log", ".szejo/audit.json"), "audit_log")
    resources_raw = _as_dict(data.get("resources", {}), "resources")
    resources = SandboxResources(
        memory=_as_str(resources_raw.get("memory", "256m"), "resources.memory"),
        cpus=_as_float_str(resources_raw.get("cpus", "0.5"), "resources.cpus"),
        pids=_as_int(resources_raw.get("pids", 64), "resources.pids", minimum=1),
    )
    pool_raw = _as_dict(data.get("pool", {}), "pool")
    pool = SandboxPoolSpec(size=_as_int(pool_raw.get("size", 0), "pool.size", minimum=0))
    network = _as_str(data.get("network", NETWORK_NONE), "network")
    try:
        allowlist = parse_egress_allowlist(data.get("egress_allowlist", []))
    except EgressError as exc:
        raise SandboxError(str(exc)) from exc
    secrets = _parse_secrets(data.get("secrets"))
    return SandboxSpec(
        version=version,
        image=image,
        user=user,
        workdir=workdir,
        idle_minutes=idle_minutes,
        audit_log=audit_log,
        resources=resources,
        pool=pool,
        network=network,
        egress_allowlist=allowlist,
        secrets=secrets,
    )


def _parse_secrets(raw: Any) -> tuple[tuple[str, VaultRef], ...]:
    if raw is None:
        return ()
    if not isinstance(raw, dict):
        raise SandboxError("secrets must map names to vault:// references")
    refs: list[tuple[str, VaultRef]] = []
    for name, value in raw.items():
        if not isinstance(name, str) or not SECRET_NAME.fullmatch(name):
            raise SandboxError("secret names are UPPER_SNAKE_CASE")
        try:
            refs.append((name, parse_ref(value)))
        except VaultRefError:
            raise SandboxError(
                f"secrets.{name} must be a vault://service/name#vN reference, never a value"
            ) from None
    return tuple(sorted(refs))


def resolve_sandbox_secrets(spec: SandboxSpec, resolver: Resolver, token: str) -> dict[str, Secret]:
    return resolve_all(dict(spec.secrets), resolver, token)


def _secret_name_args(spec: SandboxSpec) -> list[str]:
    if not spec.secrets:
        return []
    return ["--env", "SZEJO_SECRET_NAMES=" + ",".join(name for name, _ in spec.secrets)]


def load_sandbox_spec(paths: SzejoPaths | None = None) -> tuple[SandboxSpec, SzejoPaths]:
    szejo = paths or find_szejo_paths()
    config = szejo.config_path("sandbox")
    example = szejo.example_path("sandbox")
    source = config if config.is_file() else example
    if not source.is_file():
        raise SandboxError(f"missing sandbox config: {config} or {example}")
    try:
        raw = json.loads(source.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SandboxError(f"invalid JSON in {source}: {exc}") from exc
    return parse_sandbox_spec(_as_dict(raw, str(source))), szejo


def audit_path(spec: SandboxSpec, paths: SzejoPaths) -> Path:
    path = Path(spec.audit_log)
    if path.is_absolute():
        return path
    return paths.root / path


def append_audit(
    spec: SandboxSpec,
    paths: SzejoPaths,
    action: str,
    sandbox_id: str | None = None,
    data: dict[str, Any] | None = None,
) -> None:
    try:
        audit.append(audit_path(spec, paths), action, {"sandbox_id": sandbox_id, **(data or {})})
    except audit.AuditError as exc:
        raise SandboxError(str(exc)) from exc


def _parse_docker_time(value: str) -> datetime | None:
    if not value or value.startswith("0001"):
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text).astimezone(UTC)
    except ValueError:
        return None


def _touch_path(spec: SandboxSpec) -> str:
    return f"{spec.workdir.rstrip('/')}/{TOUCH_NAME}"


def _read_touch(spec: SandboxSpec, name: str) -> datetime | None:
    path = _touch_path(spec)
    script = f"if [ -f '{path}' ]; then date -u -r '{path}' +%Y-%m-%dT%H:%M:%SZ; fi"
    result = _docker(
        ["exec", name, "sh", "-c", script],
        check=False,
    )
    if result.returncode != 0:
        return None
    line = (result.stdout or "").strip()
    if not line:
        return None
    return _parse_docker_time(line)


def refresh_touch(spec: SandboxSpec, name: str) -> None:
    path = _touch_path(spec)
    script = f"mkdir -p '{spec.workdir}' && date -u +%Y-%m-%dT%H:%M:%SZ > '{path}'"
    _docker(["exec", name, "sh", "-c", script], check=False)


def _derive_state(
    *,
    status: str,
    running: bool,
    touched_at: datetime | None,
    started_at: datetime | None,
) -> SandboxState:
    if status == "removing":
        return SandboxState.REMOVED
    if not running:
        if status in {"created", "restarting"}:
            return SandboxState.CREATING
        return SandboxState.STOPPED
    if touched_at is not None and (datetime.now(UTC) - touched_at).total_seconds() < 5:
        return SandboxState.RUNNING
    if touched_at is None and started_at is None:
        return SandboxState.IDLE
    return SandboxState.IDLE


def _inspect_records(paths: SzejoPaths, spec: SandboxSpec) -> list[SandboxRecord]:
    repo = _stable_repo_token(paths.root)
    result = _docker(
        [
            "ps",
            "-a",
            "--filter",
            f"label={LABEL_MANAGED}=1",
            "--filter",
            f"label={LABEL_REPO}={repo}",
            "--format",
            "{{.ID}}",
        ],
        check=False,
    )
    ids = [line.strip() for line in (result.stdout or "").splitlines() if line.strip()]
    records: list[SandboxRecord] = []
    for cid in ids:
        inspect = _docker(["inspect", cid], check=False)
        if inspect.returncode != 0:
            continue
        payload = json.loads(inspect.stdout)[0]
        labels = payload.get("Config", {}).get("Labels") or {}
        sandbox_id = labels.get(LABEL_ID)
        if not sandbox_id:
            continue
        role = labels.get(LABEL_ROLE, ROLE_ACTIVE)
        if role == ROLE_PROXY:
            continue
        state = payload.get("State", {})
        running = bool(state.get("Running"))
        status = str(state.get("Status") or "")
        started_at = _parse_docker_time(str(state.get("StartedAt") or ""))
        name = payload.get("Name", "").lstrip("/")
        touched = None
        if running:
            touched = _read_touch(spec, name)
        records.append(
            SandboxRecord(
                id=sandbox_id,
                name=name or container_name(sandbox_id),
                role=role,
                state=_derive_state(
                    status=status,
                    running=running,
                    touched_at=touched,
                    started_at=started_at,
                ),
                status=status,
                image=str(payload.get("Config", {}).get("Image") or ""),
                touched_at=touched or started_at,
            )
        )
    records.sort(key=lambda r: r.id)
    return records


def find_record(
    paths: SzejoPaths,
    spec: SandboxSpec,
    sandbox_id: str,
) -> SandboxRecord | None:
    for record in _inspect_records(paths, spec):
        if record.id == sandbox_id:
            return record
    return None


def _envoy_dir(paths: SzejoPaths, sandbox_id: str) -> Path:
    return paths.szejo_dir / "envoy" / sandbox_id


def _envoy_config_path(paths: SzejoPaths, sandbox_id: str) -> Path:
    return _envoy_dir(paths, sandbox_id) / "envoy.json"


def _envoy_log_dir(paths: SzejoPaths, sandbox_id: str) -> Path:
    return _envoy_dir(paths, sandbox_id) / "logs"


def _envoy_access_log_path(paths: SzejoPaths, sandbox_id: str) -> Path:
    return _envoy_log_dir(paths, sandbox_id) / "access.json"


def _ensure_egress_network() -> None:
    exists = _docker(["network", "inspect", EGRESS_NETWORK], check=False)
    if exists.returncode == 0:
        return
    _docker(
        [
            "network",
            "create",
            "--label",
            f"{LABEL_MANAGED}=1",
            "--label",
            f"{LABEL_ROLE}=egress",
            EGRESS_NETWORK,
        ]
    )


def _ensure_sandbox_network(sandbox_id: str, paths: SzejoPaths) -> None:
    name = network_name(sandbox_id)
    exists = _docker(["network", "inspect", name], check=False)
    if exists.returncode == 0:
        return
    _docker(
        [
            "network",
            "create",
            "--internal",
            "--label",
            f"{LABEL_MANAGED}=1",
            "--label",
            f"{LABEL_ID}={sandbox_id}",
            "--label",
            f"{LABEL_REPO}={_stable_repo_token(paths.root)}",
            name,
        ]
    )


def _write_envoy_config(spec: SandboxSpec, paths: SzejoPaths, sandbox_id: str) -> Path:
    directory = _envoy_dir(paths, sandbox_id)
    log_dir = _envoy_log_dir(paths, sandbox_id)
    directory.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)
    config_path = _envoy_config_path(paths, sandbox_id)
    access_log = _envoy_access_log_path(paths, sandbox_id)
    if not access_log.exists():
        access_log.write_text("", encoding="utf-8")
    access_log.chmod(0o666)
    log_dir.chmod(0o777)
    rendered = render_envoy_config(spec.egress_allowlist)
    if not config_path.is_file() or config_path.read_text(encoding="utf-8") != rendered:
        config_path.write_text(rendered, encoding="utf-8")
    config_path.chmod(0o644)
    return config_path


def _ensure_proxy(spec: SandboxSpec, paths: SzejoPaths, sandbox_id: str) -> None:
    _ensure_egress_network()
    _ensure_sandbox_network(sandbox_id, paths)
    config_path = _write_envoy_config(spec, paths, sandbox_id)
    log_dir = _envoy_log_dir(paths, sandbox_id)
    name = proxy_name(sandbox_id)
    existing = _docker(["inspect", name], check=False)
    if existing.returncode == 0:
        payload = json.loads(existing.stdout)[0]
        labels = payload.get("Config", {}).get("Labels") or {}
        if labels.get(LABEL_MANAGED) != "1" or labels.get(LABEL_ID) != sandbox_id:
            raise SandboxError(f"proxy name conflict: {name}")
        if not payload.get("State", {}).get("Running"):
            _docker(["start", name])
        return
    _docker(
        [
            "run",
            "-d",
            "--name",
            name,
            "--label",
            f"{LABEL_MANAGED}=1",
            "--label",
            f"{LABEL_ID}={sandbox_id}",
            "--label",
            f"{LABEL_ROLE}={ROLE_PROXY}",
            "--label",
            f"{LABEL_REPO}={_stable_repo_token(paths.root)}",
            "--network",
            network_name(sandbox_id),
            "--network-alias",
            name,
            "--user",
            "101:101",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--pids-limit",
            str(spec.resources.pids),
            "--memory",
            spec.resources.memory,
            "--cpus",
            spec.resources.cpus,
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,nodev,size=64m",
            "--mount",
            f"type=bind,src={config_path},dst=/etc/envoy/envoy.json,readonly",
            "--mount",
            f"type=bind,src={log_dir},dst=/var/log/envoy",
            "--restart",
            "no",
            ENVOY_IMAGE,
            "-c",
            "/etc/envoy/envoy.json",
            "--log-level",
            "error",
            "--file-flush-interval-msec",
            "100",
        ]
    )
    _docker(["network", "connect", EGRESS_NETWORK, name], check=False)
    for _ in range(50):
        inspect = _docker(["inspect", name], check=False)
        if inspect.returncode != 0:
            time.sleep(0.2)
            continue
        if not json.loads(inspect.stdout)[0].get("State", {}).get("Running"):
            time.sleep(0.2)
            continue
        if _proxy_ready(name):
            return
        time.sleep(0.2)
    raise SandboxError(f"envoy proxy failed to become ready: {name}")


def _proxy_ready(name: str) -> bool:
    probe = _docker(
        [
            "exec",
            name,
            "bash",
            "-c",
            f"timeout 0.5 bash -c '</dev/tcp/127.0.0.1/{PROXY_LISTEN_PORT}'",
        ],
        check=False,
    )
    return probe.returncode == 0


def sync_egress_audit(spec: SandboxSpec, paths: SzejoPaths, sandbox_id: str) -> None:
    if spec.network != NETWORK_EGRESS_PROXY:
        return
    access_log = _envoy_access_log_path(paths, sandbox_id)
    if not access_log.is_file():
        return
    time.sleep(0.15)
    cursor_path = _envoy_dir(paths, sandbox_id) / "access.offset"
    offset = 0
    if cursor_path.is_file():
        try:
            offset = int(cursor_path.read_text(encoding="utf-8").strip() or "0")
        except ValueError:
            offset = 0
    raw = access_log.read_bytes()
    if offset > len(raw):
        offset = 0
    chunk = raw[offset:].decode("utf-8", errors="replace")
    if not chunk:
        return
    consumed = offset
    for line in chunk.splitlines(keepends=True):
        consumed += len(line.encode("utf-8"))
        text = line.strip()
        if not text:
            continue
        try:
            entry = json.loads(text)
        except json.JSONDecodeError:
            continue
        if not isinstance(entry, dict):
            continue
        event_type, data = access_log_to_audit_data(spec.egress_allowlist, entry)
        append_audit(spec, paths, event_type, sandbox_id, data)
    cursor_path.write_text(str(consumed), encoding="utf-8")


def _proxy_url(sandbox_id: str) -> str:
    return f"http://{proxy_name(sandbox_id)}:{PROXY_LISTEN_PORT}"


def _hardening_args(spec: SandboxSpec, sandbox_id: str, role: str, paths: SzejoPaths) -> list[str]:
    if spec.network == NETWORK_EGRESS_PROXY:
        network_args = ["--network", network_name(sandbox_id)]
        proxy = _proxy_url(sandbox_id)
        env_args = [
            "--env",
            f"HTTP_PROXY={proxy}",
            "--env",
            f"HTTPS_PROXY={proxy}",
            "--env",
            f"http_proxy={proxy}",
            "--env",
            f"https_proxy={proxy}",
            "--env",
            "NO_PROXY=",
            "--env",
            "no_proxy=",
        ]
    else:
        network_args = ["--network", "none"]
        env_args = []
    args = [
        "--name",
        container_name(sandbox_id),
        "--label",
        f"{LABEL_MANAGED}=1",
        "--label",
        f"{LABEL_ID}={sandbox_id}",
        "--label",
        f"{LABEL_ROLE}={role}",
        "--label",
        f"{LABEL_REPO}={_stable_repo_token(paths.root)}",
        "--user",
        spec.user,
        "--read-only",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,nodev,size=64m",
        "--tmpfs",
        "/run:rw,noexec,nosuid,nodev,size=16m",
        "--mount",
        f"type=volume,src={volume_name(sandbox_id)},dst={spec.workdir}",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--pids-limit",
        str(spec.resources.pids),
        "--memory",
        spec.resources.memory,
        "--cpus",
        spec.resources.cpus,
        *network_args,
        *env_args,
        *_secret_name_args(spec),
        "--restart",
        "no",
    ]
    require_hardening(args, spec)
    return args


FORBIDDEN_FLAGS = frozenset(
    {
        "--privileged",
        "--cap-add",
        "--pid",
        "--ipc",
        "--uts",
        "--userns",
        "--device",
        "--volume",
        "-v",
        "--volumes-from",
        "--security-opt=seccomp=unconfined",
    }
)


def _flag_values(args: list[str], flag: str) -> list[str]:
    return [args[i + 1] for i, item in enumerate(args[:-1]) if item == flag]


def require_hardening(args: list[str], spec: SandboxSpec) -> None:
    required = {
        "--cap-drop": ["ALL"],
        "--security-opt": ["no-new-privileges:true"],
        "--user": [spec.user],
        "--pids-limit": [str(spec.resources.pids)],
        "--memory": [spec.resources.memory],
        "--cpus": [spec.resources.cpus],
        "--restart": ["no"],
    }
    for flag, expected in required.items():
        if _flag_values(args, flag) != expected:
            raise SandboxError(f"sandbox hardening missing or changed: {flag}")
    if "--read-only" not in args:
        raise SandboxError("sandbox hardening missing or changed: --read-only")
    networks = _flag_values(args, "--network")
    if len(networks) != 1 or networks[0] in {"host", "bridge", "default"}:
        raise SandboxError("sandbox hardening missing or changed: --network")
    if spec.network == NETWORK_NONE and networks != ["none"]:
        raise SandboxError("sandbox hardening missing or changed: --network none")
    for item in args:
        if item in FORBIDDEN_FLAGS or "docker.sock" in item:
            raise SandboxError(f"sandbox hardening forbids {item}")
    for mount in _flag_values(args, "--mount"):
        if not mount.startswith("type=volume,"):
            raise SandboxError("sandbox hardening forbids non-volume mounts")


def _ensure_volume(sandbox_id: str) -> None:
    name = volume_name(sandbox_id)
    exists = _docker(["volume", "inspect", name], check=False)
    if exists.returncode == 0:
        return
    _docker(["volume", "create", name])


def _prepare_helper_args(spec: SandboxSpec, sandbox_id: str) -> list[str]:
    return [
        "run",
        "--rm",
        "--user",
        "0:0",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,nodev,size=64m",
        "--tmpfs",
        "/run:rw,noexec,nosuid,nodev,size=16m",
        "--mount",
        f"type=volume,src={volume_name(sandbox_id)},dst={spec.workdir}",
        "--cap-drop",
        "ALL",
        "--cap-add",
        "CHOWN",
        "--cap-add",
        "FOWNER",
        "--security-opt",
        "no-new-privileges:true",
        "--pids-limit",
        str(spec.resources.pids),
        "--memory",
        spec.resources.memory,
        "--cpus",
        spec.resources.cpus,
        "--network",
        "none",
        spec.image,
    ]


def _prepare_workspace(spec: SandboxSpec, sandbox_id: str) -> None:
    _ensure_volume(sandbox_id)
    base = _prepare_helper_args(spec, sandbox_id)
    _docker([*base, "chown", "-R", spec.user, spec.workdir])
    _docker([*base, "chmod", "755", spec.workdir])


def _create_container(
    spec: SandboxSpec,
    paths: SzejoPaths,
    sandbox_id: str,
    *,
    role: str,
) -> None:
    if not ID_PATTERN.match(sandbox_id):
        raise SandboxError(f"invalid sandbox id: {sandbox_id}")
    if spec.network == NETWORK_EGRESS_PROXY:
        _ensure_proxy(spec, paths, sandbox_id)
    _prepare_workspace(spec, sandbox_id)
    name = container_name(sandbox_id)
    existing = _docker(["inspect", name], check=False)
    if existing.returncode == 0:
        payload = json.loads(existing.stdout)[0]
        labels = payload.get("Config", {}).get("Labels") or {}
        if labels.get(LABEL_MANAGED) != "1" or labels.get(LABEL_ID) != sandbox_id:
            raise SandboxError(f"container name conflict: {name}")
        if payload.get("State", {}).get("Running"):
            return
        _docker(["start", name])
        refresh_touch(spec, name)
        return
    args = [
        "run",
        "-d",
        *_hardening_args(spec, sandbox_id, role, paths),
        spec.image,
        *KEEPALIVE_CMD,
    ]
    _docker(args)
    refresh_touch(spec, name)


def _claim_warm(spec: SandboxSpec, paths: SzejoPaths, warm: SandboxRecord) -> str:
    name = warm.name
    _docker(["rm", "-f", name], check=False)
    _create_container(spec, paths, warm.id, role=ROLE_ACTIVE)
    return warm.id


def sandbox_create(spec: SandboxSpec, paths: SzejoPaths, sandbox_id: str | None = None) -> str:
    if sandbox_id:
        if not ID_PATTERN.match(sandbox_id):
            raise SandboxError(f"invalid sandbox id: {sandbox_id}")
        record = find_record(paths, spec, sandbox_id)
        if record and record.state != SandboxState.REMOVED:
            if spec.network == NETWORK_EGRESS_PROXY:
                _ensure_proxy(spec, paths, sandbox_id)
            if record.status != "running":
                _docker(["start", record.name], check=False)
            refresh_touch(spec, container_name(sandbox_id))
            append_audit(spec, paths, audit.SANDBOX_CREATED, sandbox_id, {"idempotent": True})
            return sandbox_id
        _create_container(spec, paths, sandbox_id, role=ROLE_ACTIVE)
        append_audit(spec, paths, audit.SANDBOX_CREATED, sandbox_id, {"role": ROLE_ACTIVE})
        return sandbox_id

    for record in _inspect_records(paths, spec):
        if record.role == ROLE_WARM and record.status == "running":
            claimed = _claim_warm(spec, paths, record)
            append_audit(
                spec,
                paths,
                audit.SANDBOX_CREATED,
                claimed,
                {"role": ROLE_ACTIVE, "claimed_warm": True},
            )
            return claimed

    sid = new_sandbox_id()
    _create_container(spec, paths, sid, role=ROLE_ACTIVE)
    append_audit(spec, paths, audit.SANDBOX_CREATED, sid, {"role": ROLE_ACTIVE})
    return sid


def create_sandbox(sandbox_id: str | None = None) -> int:
    spec, paths = load_sandbox_spec()
    print(sandbox_create(spec, paths, sandbox_id))
    return 0


def sandbox_records(spec: SandboxSpec, paths: SzejoPaths) -> list[SandboxRecord]:
    records = _inspect_records(paths, spec)
    append_audit(spec, paths, audit.SANDBOX_LISTED, None, {"count": len(records)})
    return records


def list_sandboxes() -> int:
    spec, paths = load_sandbox_spec()
    records = sandbox_records(spec, paths)
    if not records:
        return 0
    print(f"{'ID':<18} {'ROLE':<8} {'STATE':<10} {'STATUS':<12} IMAGE")
    for record in records:
        print(
            f"{record.id:<18} {record.role:<8} {record.state.value:<10} "
            f"{record.status:<12} {record.image}"
        )
    return 0


def _prepare_exec(
    spec: SandboxSpec, paths: SzejoPaths, sandbox_id: str, command: list[str]
) -> SandboxRecord:
    if not command:
        raise SandboxError("exec requires a command")
    record = find_record(paths, spec, sandbox_id)
    if record is None:
        raise SandboxNotFound(f"sandbox not found: {sandbox_id}")
    if record.status != "running":
        _docker(["start", record.name])
        if spec.network == NETWORK_EGRESS_PROXY:
            _ensure_proxy(spec, paths, sandbox_id)
    refresh_touch(spec, record.name)
    append_audit(
        spec,
        paths,
        audit.SANDBOX_EXECUTED,
        sandbox_id,
        {"command": command},
    )
    return record


def exec_sandbox(sandbox_id: str, command: list[str]) -> int:
    spec, paths = load_sandbox_spec()
    record = _prepare_exec(spec, paths, sandbox_id, command)
    _require_docker()
    result = subprocess.run(
        ["docker", "exec", "-i", "-w", spec.workdir, record.name, *command],
        check=False,
    )
    sync_egress_audit(spec, paths, sandbox_id)
    refresh_touch(spec, record.name)
    return int(result.returncode)


def _clip(data: bytes | str | None, limit: int) -> str:
    if data is None:
        return ""
    raw = data.encode("utf-8", "replace") if isinstance(data, str) else data
    return raw[:limit].decode("utf-8", "replace")


def sandbox_exec_capture(
    spec: SandboxSpec,
    paths: SzejoPaths,
    sandbox_id: str,
    command: list[str],
    *,
    timeout: float,
    limit: int,
) -> ExecResult:
    record = _prepare_exec(spec, paths, sandbox_id, command)
    _require_docker()
    try:
        result = subprocess.run(
            ["docker", "exec", "-w", spec.workdir, record.name, *command],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        outcome = ExecResult(
            exit_code=int(result.returncode),
            stdout=_clip(result.stdout, limit),
            stderr=_clip(result.stderr, limit),
        )
    except subprocess.TimeoutExpired as exc:
        _docker(["restart", "-t", "1", record.name], check=False)
        outcome = ExecResult(
            exit_code=124,
            stdout=_clip(exc.stdout, limit),
            stderr=_clip(exc.stderr, limit),
            timed_out=True,
        )
    sync_egress_audit(spec, paths, sandbox_id)
    refresh_touch(spec, record.name)
    return outcome


def attach_sandbox(sandbox_id: str) -> int:
    spec, paths = load_sandbox_spec()
    record = find_record(paths, spec, sandbox_id)
    if record is None:
        raise SandboxError(f"sandbox not found: {sandbox_id}")
    if record.status != "running":
        _docker(["start", record.name])
    refresh_touch(spec, record.name)
    append_audit(spec, paths, audit.SANDBOX_ATTACHED, sandbox_id, {})
    shell = ["sh"]
    probe = _docker(["exec", record.name, "sh", "-c", "command -v bash"], check=False)
    if probe.returncode == 0 and (probe.stdout or "").strip():
        shell = ["bash"]
    _require_docker()
    tty = sys.stdin.isatty() and sys.stdout.isatty()
    args = ["docker", "exec", "-i", "-w", spec.workdir]
    if tty:
        args.append("-t")
    args.extend([record.name, *shell])
    result = subprocess.run(args, check=False)
    refresh_touch(spec, record.name)
    return int(result.returncode)


def interrupt_sandbox(sandbox_id: str) -> int:
    spec, paths = load_sandbox_spec()
    record = find_record(paths, spec, sandbox_id)
    if record is None:
        raise SandboxError(f"sandbox not found: {sandbox_id}")
    if record.status != "running":
        append_audit(spec, paths, audit.SANDBOX_INTERRUPTED, sandbox_id, {})
        return 0
    result = _docker(
        [
            "exec",
            record.name,
            "sh",
            "-c",
            "kill -s INT -1 2>/dev/null || kill -s INT -- -1",
        ],
        check=False,
    )
    append_audit(
        spec,
        paths,
        audit.SANDBOX_INTERRUPTED,
        sandbox_id,
        {"ok": result.returncode == 0},
    )
    refresh_touch(spec, record.name)
    return 0


def reap_sandboxes(*, idle_minutes: int | None = None) -> int:
    spec, paths = load_sandbox_spec()
    cutoff = spec.idle_minutes if idle_minutes is None else idle_minutes
    if cutoff < 0:
        raise SandboxError("idle minutes must be >= 0")
    now = datetime.now(UTC)
    reaped: list[str] = []
    for record in _inspect_records(paths, spec):
        if record.status != "running":
            continue
        touched = record.touched_at
        if touched is None:
            continue
        age_minutes = (now - touched).total_seconds() / 60.0
        if age_minutes >= cutoff:
            _docker(["stop", record.name], check=False)
            reaped.append(record.id)
            append_audit(
                spec,
                paths,
                audit.SANDBOX_REAPED,
                record.id,
                {"age_minutes": round(age_minutes, 3), "idle_minutes": cutoff},
            )
    if reaped:
        print("\n".join(reaped))
    return 0


def _remove_proxy_and_network(paths: SzejoPaths, sandbox_id: str) -> None:
    _docker(["rm", "-f", proxy_name(sandbox_id)], check=False)
    _docker(["network", "rm", network_name(sandbox_id)], check=False)
    remaining = _docker(
        [
            "ps",
            "-a",
            "--filter",
            f"label={LABEL_MANAGED}=1",
            "--filter",
            f"label={LABEL_ROLE}={ROLE_PROXY}",
            "--format",
            "{{.ID}}",
        ],
        check=False,
    )
    if not (remaining.stdout or "").strip():
        _docker(["network", "rm", EGRESS_NETWORK], check=False)
    envoy_dir = _envoy_dir(paths, sandbox_id)
    if envoy_dir.is_dir():
        for child in sorted(envoy_dir.rglob("*"), reverse=True):
            if child.is_file():
                child.unlink(missing_ok=True)
            elif child.is_dir():
                with contextlib.suppress(OSError):
                    child.rmdir()
        with contextlib.suppress(OSError):
            envoy_dir.rmdir()


def down_sandbox(sandbox_id: str | None = None) -> int:
    spec, paths = load_sandbox_spec()
    sandbox_down(spec, paths, sandbox_id)
    return 0


def sandbox_down(spec: SandboxSpec, paths: SzejoPaths, sandbox_id: str | None = None) -> None:
    records = _inspect_records(paths, spec)
    if sandbox_id:
        targets = [r for r in records if r.id == sandbox_id]
        if not targets:
            _remove_proxy_and_network(paths, sandbox_id)
            append_audit(spec, paths, audit.SANDBOX_REMOVED, sandbox_id, {"missing": True})
            return
    else:
        targets = records
    for record in targets:
        sync_egress_audit(spec, paths, record.id)
        _docker(["rm", "-f", record.name], check=False)
        _docker(["volume", "rm", "-f", volume_name(record.id)], check=False)
        _remove_proxy_and_network(paths, record.id)
        append_audit(spec, paths, audit.SANDBOX_REMOVED, record.id, {})


def atlas_profile(spec: SandboxSpec) -> SandboxSpec:
    return replace(spec, network=NETWORK_NONE, egress_allowlist=(), secrets=())


def pool_fill() -> int:
    spec, paths = load_sandbox_spec()
    desired = spec.pool.size
    warm = [
        r for r in _inspect_records(paths, spec) if r.role == ROLE_WARM and r.status == "running"
    ]
    created: list[str] = []
    while len(warm) + len(created) < desired:
        sid = new_sandbox_id()
        _create_container(spec, paths, sid, role=ROLE_WARM)
        created.append(sid)
        append_audit(spec, paths, audit.SANDBOX_POOL_FILLED, sid, {"role": ROLE_WARM})
    if created:
        print("\n".join(created))
    return 0


def cmd_create(sandbox_id: str | None = None) -> int:
    try:
        return create_sandbox(sandbox_id)
    except (SandboxError, SzejoDiscoveryError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


def cmd_ls() -> int:
    try:
        return list_sandboxes()
    except (SandboxError, SzejoDiscoveryError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


def cmd_exec(sandbox_id: str, command: list[str]) -> int:
    try:
        return exec_sandbox(sandbox_id, command)
    except (SandboxError, SzejoDiscoveryError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


def cmd_attach(sandbox_id: str) -> int:
    try:
        return attach_sandbox(sandbox_id)
    except (SandboxError, SzejoDiscoveryError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


def cmd_interrupt(sandbox_id: str) -> int:
    try:
        return interrupt_sandbox(sandbox_id)
    except (SandboxError, SzejoDiscoveryError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


def cmd_reap(idle_minutes: int | None = None) -> int:
    try:
        return reap_sandboxes(idle_minutes=idle_minutes)
    except (SandboxError, SzejoDiscoveryError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


def cmd_down(sandbox_id: str | None = None) -> int:
    try:
        return down_sandbox(sandbox_id)
    except (SandboxError, SzejoDiscoveryError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


def cmd_pool_fill() -> int:
    try:
        return pool_fill()
    except (SandboxError, SzejoDiscoveryError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
