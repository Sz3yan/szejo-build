from __future__ import annotations

import ipaddress
import json
import re
import shutil
import socket
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from szejo.discovery import SzejoDiscoveryError, SzejoPaths, find_szejo_paths
from szejo.schemautil import ContractError, atomic_write_text, dumps_json, validate_instance

CONFIG_NAME = "build"
SCHEMA_NAME = "build.schema.json"
DEFAULT_SUFFIX = "build.example.internal"
DEFAULT_PORT = 80
PROBE_LABEL = "szejo-check"
LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

Resolver = Callable[[str], list[str]]
Binder = Callable[[str], str | None]


class HostConfigError(Exception):
    pass


@dataclass(frozen=True)
class HostConfig:
    suffix: str
    listen: str
    port: int = DEFAULT_PORT

    def document(self) -> dict[str, Any]:
        return {"version": 1, "suffix": self.suffix, "listen": self.listen, "port": self.port}

    def app_host(self, app: str, branch: str | None = None) -> str:
        return f"{branch}.{app}.{self.suffix}" if branch else f"{app}.{self.suffix}"

    def url(self, host: str) -> str:
        return f"http://{host}" if self.port == DEFAULT_PORT else f"http://{host}:{self.port}"

    def record(self) -> str:
        kind = "AAAA" if ipaddress.ip_address(self.listen).version == 6 else "A"
        return f"*.{self.suffix}  {kind}  {self.listen}"


@dataclass(frozen=True)
class Check:
    name: str
    ok: bool
    detail: str = ""


def normalize_suffix(raw: str) -> str:
    suffix = raw.strip().lower().rstrip(".")
    labels = suffix.split(".")
    if len(suffix) > 200 or len(labels) < 2 or not all(LABEL.match(label) for label in labels):
        raise HostConfigError(
            f"suffix {raw!r} is not a DNS name like {DEFAULT_SUFFIX} (letters, digits, hyphens)"
        )
    return suffix


def address_problem(raw: str) -> str | None:
    try:
        address = ipaddress.ip_address(raw.strip())
    except ValueError:
        return f"{raw!r} is not an IP address"
    if address.is_unspecified:
        return "listening on every interface would expose apps beyond your network"
    if address.is_multicast or address.is_link_local:
        return f"{raw} is not an address apps can be served on"
    if address.is_global:
        return f"{raw} is a public internet address; use a LAN or Tailscale address"
    return None


def normalize_listen(raw: str) -> str:
    problem = address_problem(raw)
    if problem:
        raise HostConfigError(problem)
    return str(ipaddress.ip_address(raw.strip()))


def load(paths: SzejoPaths) -> HostConfig:
    path = paths.config_path(CONFIG_NAME)
    if not path.is_file():
        raise HostConfigError("build is not set up yet: run szejo init")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise HostConfigError(f"{path}: invalid JSON: {exc}") from exc
    errors = validate_instance(data, SCHEMA_NAME, paths=paths)
    if errors:
        raise HostConfigError(f"{path}: " + "; ".join(errors))
    return HostConfig(
        suffix=normalize_suffix(data["suffix"]),
        listen=normalize_listen(data["listen"]),
        port=int(data["port"]),
    )


def save(paths: SzejoPaths, config: HostConfig) -> bool:
    errors = validate_instance(config.document(), SCHEMA_NAME, paths=paths)
    if errors:
        raise HostConfigError("; ".join(errors))
    return atomic_write_text(paths.config_path(CONFIG_NAME), dumps_json(config.document()))


def candidate_addresses() -> list[str]:
    tool = shutil.which("ip")
    if tool is None:
        return []
    try:
        out = subprocess.run(
            [tool, "-j", "addr", "show"], capture_output=True, text=True, check=True, timeout=5
        ).stdout
        links = json.loads(out)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return []
    found: list[str] = []
    for link in links if isinstance(links, list) else []:
        for info in link.get("addr_info", []) if isinstance(link, dict) else []:
            local = info.get("local") if isinstance(info, dict) else None
            if isinstance(local, str) and address_problem(local) is None:
                address = ipaddress.ip_address(local)
                if not address.is_loopback and local not in found:
                    found.append(local)
    return found


def system_resolver(name: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError):
        return []
    return sorted({str(info[4][0]) for info in infos})


def system_binder(address: str) -> str | None:
    family = socket.AF_INET6 if ipaddress.ip_address(address).version == 6 else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.bind((address, 0))
    except OSError as exc:
        return exc.strerror or str(exc)
    return None


def run_checks(
    config: HostConfig,
    *,
    resolver: Resolver = system_resolver,
    binder: Binder = system_binder,
) -> list[Check]:
    checks: list[Check] = []
    problem = address_problem(config.listen)
    checks.append(Check("listen address is LAN or tailnet only", problem is None, problem or ""))
    if ipaddress.ip_address(config.listen).is_loopback:
        checks.append(
            Check("reachable from other devices", False, "loopback works on this host only")
        )
    bind_error = binder(config.listen)
    checks.append(
        Check(
            "listen address is on this host",
            bind_error is None,
            f"cannot use {config.listen}: {bind_error}" if bind_error else "",
        )
    )
    probe = f"{PROBE_LABEL}.{config.suffix}"
    answers = resolver(probe)
    if not answers:
        dns = Check(f"*.{config.suffix} resolves", False, "no answer yet; add the record above")
    elif config.listen not in answers:
        dns = Check(
            f"*.{config.suffix} resolves",
            False,
            f"points at {', '.join(answers)}, not {config.listen}",
        )
    else:
        dns = Check(f"*.{config.suffix} resolves", True)
    checks.append(dns)
    return checks


def render(config: HostConfig, checks: list[Check], *, wrote: bool) -> str:
    lines = []
    if wrote:
        lines.append("wrote .szejo/build.json")
    lines += [
        "",
        "add this DNS record in your router, Pi-hole or Tailscale split DNS:",
        f"  {config.record()}",
        "",
        "checks",
    ]
    width = max(len(check.name) for check in checks)
    for check in checks:
        mark = "✓" if check.ok else "✗"
        detail = f"  {check.detail}" if check.detail else ""
        lines.append(f"  {check.name.ljust(width)}  {mark}{detail}")
    lines += [
        "",
        f"production  {config.url(config.app_host('<app>'))}",
        f"previews    {config.url(config.app_host('<app>', '<branch>'))}",
        "keep no router port forwards to this host",
    ]
    return "\n".join(lines) + "\n"


def _ask(prompt: str, default: str | None, ask: Callable[[str], str]) -> str:
    shown = f"{prompt} [{default}]: " if default else f"{prompt}: "
    answer = ask(shown).strip()
    return answer or (default or "")


def resolve_config(
    paths: SzejoPaths,
    suffix: str | None,
    listen: str | None,
    port: int | None,
    *,
    interactive: bool,
    ask: Callable[[str], str] = input,
    candidates: Callable[[], list[str]] = candidate_addresses,
) -> HostConfig:
    try:
        current: HostConfig | None = load(paths)
    except HostConfigError:
        current = None
    if suffix is None:
        default_suffix = current.suffix if current else DEFAULT_SUFFIX
        if interactive and current is None:
            suffix = _ask("name suffix", default_suffix, ask)
        else:
            suffix = default_suffix
    if listen is None:
        if current is not None:
            listen = current.listen
        elif interactive:
            found = candidates()
            if found:
                print("addresses on this host you can listen on:")
                for address in found:
                    print(f"  {address}")
            listen = _ask("listen address", found[0] if found else None, ask)
        else:
            raise HostConfigError("give --listen with this host's LAN or Tailscale address")
    if port is None:
        port = current.port if current else DEFAULT_PORT
    if not 1 <= port <= 65535:
        raise HostConfigError(f"port {port} is out of range")
    return HostConfig(suffix=normalize_suffix(suffix), listen=normalize_listen(listen), port=port)


def cmd_init(
    suffix: str | None,
    listen: str | None,
    port: int | None,
    *,
    paths: SzejoPaths | None = None,
    interactive: bool | None = None,
    resolver: Resolver = system_resolver,
    binder: Binder = system_binder,
) -> int:
    try:
        szejo = paths or find_szejo_paths()
        config = resolve_config(
            szejo,
            suffix,
            listen,
            port,
            interactive=sys.stdin.isatty() if interactive is None else interactive,
        )
        wrote = save(szejo, config)
    except (HostConfigError, ContractError, SzejoDiscoveryError, EOFError) as exc:
        print(f"init: {exc}", file=sys.stderr)
        return 1
    checks = run_checks(config, resolver=resolver, binder=binder)
    sys.stdout.write(render(config, checks, wrote=wrote))
    return 0 if all(check.ok for check in checks) else 1
