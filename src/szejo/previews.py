from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from szejo import apps, builder, hostconfig, production, router
from szejo.discovery import SzejoPaths
from szejo.hostconfig import HostConfig, HostConfigError
from szejo.router import Route
from szejo.schemautil import atomic_write_text, dumps_json

MAX_PREVIEWS = 3
HEALTH_PATH = "/health"
HEALTH_TIMEOUT = 60.0


class PreviewError(Exception):
    pass


@dataclass(frozen=True)
class Candidate:
    app: str
    branch: str
    label: str
    commit: str
    port: int
    seen_at: str

    @property
    def project(self) -> str:
        digest = hashlib.sha256(f"{self.app}\0{self.branch}".encode()).hexdigest()[:6]
        return f"szejo-{self.app}-{self.label}"[:48].rstrip("-") + f"-{digest}"


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def registry_path(paths: SzejoPaths) -> Path:
    return paths.szejo_dir / "state" / "previews.json"


def load_registry(paths: SzejoPaths) -> dict[str, dict[str, Any]]:
    path = registry_path(paths)
    if not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    previews = data.get("previews") if isinstance(data, dict) else None
    return previews if isinstance(previews, dict) else {}


def save_registry(paths: SzejoPaths, previews: dict[str, dict[str, Any]]) -> None:
    atomic_write_text(registry_path(paths), dumps_json({"version": 1, "previews": previews}))


def runtime_file(paths: SzejoPaths, candidate: Candidate) -> Path:
    return paths.szejo_dir / "state" / candidate.app / "previews" / f"{candidate.project}.json"


def runtime_config(
    saved: dict[str, Any], app: str, branch: str, commit: str, alias: str
) -> dict[str, Any]:
    config: dict[str, Any] = copy.deepcopy(saved["config"])
    source = Path(saved["source"])
    config.pop("name", None)
    services: dict[str, Any] = config.get("services") or {}
    web = [name for name, spec in services.items() if spec.get("build")]
    if len(web) != 1:
        raise PreviewError("the saved compose file has no single web service")
    for name, spec in services.items():
        spec.pop("ports", None)
        spec.pop("container_name", None)
        for volume in spec.get("volumes") or []:
            if not isinstance(volume, dict) or volume.get("type") != "bind":
                continue
            if Path(str(volume.get("source", ""))).is_relative_to(source):
                raise PreviewError(
                    f"{name} mounts a folder from the repo; bake those files into the image"
                )
    spec = services[web[0]]
    spec.pop("build")
    spec["image"] = builder.image_ref(app, commit)
    spec["pull_policy"] = "never"
    labels = spec.get("labels") or {}
    if isinstance(labels, dict):
        labels.update({"szejo.app": app, "szejo.branch": branch})
        spec["labels"] = labels
    networks = spec.get("networks") or {"default": None}
    if isinstance(networks, list):
        networks = {name: None for name in networks}
    networks[router.NETWORK] = {"aliases": [alias]}
    spec["networks"] = networks
    config.setdefault("networks", {})[router.NETWORK] = {"external": True, "name": router.NETWORK}
    return config


def candidates(paths: SzejoPaths) -> list[Candidate]:
    found: list[Candidate] = []
    for app in apps.load_apps(paths):
        branches = apps.load_state(paths, app.name).get("branches", {})
        for branch, entry in branches.items():
            build = entry.get("build") or {}
            if build.get("status") != "built" or build.get("commit") != entry.get("commit"):
                continue
            if not builder.compose_path(paths, app.name, entry["commit"]).is_file():
                continue
            found.append(
                Candidate(
                    app=app.name,
                    branch=branch,
                    label=entry.get("label") or apps.label_for(branch),
                    commit=entry["commit"],
                    port=int(build.get("port", 0)),
                    seen_at=str(entry.get("seen_at", "")),
                )
            )
    return sorted(found, key=lambda c: (c.seen_at, c.app, c.branch), reverse=True)


def _compose(args: list[str]) -> None:
    try:
        result = subprocess.run(
            ["docker", "compose", *args], capture_output=True, text=True, timeout=300, check=False
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise PreviewError(f"docker compose could not run: {exc}") from exc
    if result.returncode != 0:
        lines = (result.stderr or result.stdout).strip().splitlines()
        raise PreviewError(lines[-1] if lines else f"docker compose exited {result.returncode}")


def compose_up(project: str, file: Path) -> None:
    _compose(["-p", project, "-f", str(file), "up", "-d", "--no-build", "--remove-orphans"])


def compose_down(project: str) -> None:
    _compose(["-p", project, "down", "--volumes", "--remove-orphans"])


def probe(url: str, host: str) -> int:
    request = urllib.request.Request(url, headers={"Host": host})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=3) as response:
            return int(response.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)
    except (urllib.error.URLError, OSError):
        return 0


@dataclass
class Runtime:
    up: Callable[[str, Path], None] = compose_up
    down: Callable[[str], None] = compose_down
    route: Callable[[SzejoPaths, HostConfig, list[Route]], None] = router.apply
    check: Callable[[str, str], int] = probe
    prepare: Callable[[], None] = router.ensure_network
    sleep: Callable[[float], None] = time.sleep
    health_timeout: float = HEALTH_TIMEOUT
    lines: list[str] = field(default_factory=list)


def health_url(config: HostConfig) -> str:
    return f"http://{_url_host(config.listen)}:{config.port}{HEALTH_PATH}"


def wait_healthy(config: HostConfig, host: str, runtime: Runtime) -> int:
    url = health_url(config)
    deadline = time.monotonic() + runtime.health_timeout
    while True:
        status = runtime.check(url, host)
        if 200 <= status < 300 or time.monotonic() >= deadline:
            return status
        runtime.sleep(2.0)


def _url_host(address: str) -> str:
    return f"[{address}]" if ":" in address else address


def _set_branch_preview(paths: SzejoPaths, app: str, branch: str, value: dict[str, Any]) -> None:
    state = apps.load_state(paths, app)
    entry = state.get("branches", {}).get(branch)
    if entry is None:
        return
    entry["preview"] = value
    atomic_write_text(apps.state_path(paths, app), dumps_json(state))


def sync(paths: SzejoPaths, config: HostConfig, runtime: Runtime | None = None) -> list[str]:
    runtime = runtime or Runtime()
    registry = load_registry(paths)
    ranked = candidates(paths)
    wanted = {c.project: c for c in ranked[:MAX_PREVIEWS]}
    for candidate in ranked[MAX_PREVIEWS:]:
        _set_branch_preview(
            paths,
            candidate.app,
            candidate.branch,
            {"commit": candidate.commit, "status": "queued"},
        )
    for project in sorted(set(registry) - set(wanted)):
        old = registry.pop(project)
        try:
            runtime.down(project)
            runtime.lines.append(f"{old['app']}  {old['branch']}  preview removed")
        except PreviewError as exc:
            registry[project] = old
            runtime.lines.append(f"{old['app']}  {old['branch']}  preview not removed: {exc}")
    started: list[Candidate] = []
    if any(registry.get(p, {}).get("commit") != c.commit for p, c in wanted.items()):
        runtime.prepare()
    for project, candidate in wanted.items():
        current = registry.get(project, {})
        if current.get("commit") == candidate.commit and current.get("status") != "failed":
            continue
        try:
            saved = json.loads(
                builder.compose_path(paths, candidate.app, candidate.commit).read_text(
                    encoding="utf-8"
                )
            )
            file = runtime_file(paths, candidate)
            config_doc = runtime_config(
                saved, candidate.app, candidate.branch, candidate.commit, candidate.project
            )
            atomic_write_text(file, dumps_json(config_doc))
            runtime.up(project, file)
        except (PreviewError, OSError, json.JSONDecodeError, KeyError) as exc:
            registry[project] = _entry(candidate, "failed", str(exc))
            runtime.lines.append(f"{candidate.app}  {candidate.branch}  preview failed: {exc}")
            continue
        registry[project] = _entry(candidate, "starting")
        started.append(candidate)
    save_registry(paths, registry)
    runtime.route(paths, config, all_routes(paths, config))
    for candidate in started:
        host = config.app_host(candidate.app, candidate.label)
        status = wait_healthy(config, host, runtime)
        healthy = 200 <= status < 300
        registry[candidate.project]["status"] = "healthy" if healthy else "unhealthy"
        registry[candidate.project]["health"] = status
        detail = (
            "healthy" if healthy else f"not healthy: {HEALTH_PATH} gave {status or 'no answer'}"
        )
        runtime.lines.append(
            f"{candidate.app}  {candidate.branch}  preview {detail}  → {config.url(host)}"
        )
    for project, entry in registry.items():
        if entry.get("status") != "unhealthy" or project not in wanted:
            continue
        host = config.app_host(entry["app"], entry["label"])
        status = runtime.check(
            f"http://{_url_host(config.listen)}:{config.port}{HEALTH_PATH}", host
        )
        if 200 <= status < 300:
            entry["status"] = "healthy"
            entry["health"] = status
            runtime.lines.append(f"{entry['app']}  {entry['branch']}  preview healthy now")
    save_registry(paths, registry)
    for entry in registry.values():
        _set_branch_preview(
            paths,
            entry["app"],
            entry["branch"],
            {k: entry[k] for k in ("commit", "status", "error") if k in entry},
        )
    return runtime.lines


def all_routes(paths: SzejoPaths, config: HostConfig, *extra: Route) -> list[Route]:
    found = [
        Route(
            host=config.app_host(entry["app"], entry["label"]),
            cluster=project,
            target=project,
            port=int(entry["port"]),
        )
        for project, entry in sorted(load_registry(paths).items())
        if entry.get("status") != "failed"
    ]
    return found + production.routes(paths, config) + list(extra)


def _entry(candidate: Candidate, status: str, error: str | None = None) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "app": candidate.app,
        "branch": candidate.branch,
        "label": candidate.label,
        "commit": candidate.commit,
        "port": candidate.port,
        "status": status,
        "started_at": _now(),
    }
    if error:
        entry["error"] = error
    return entry


def watch_hook(paths: SzejoPaths) -> list[str]:
    lines = builder.watch_hook(paths)
    try:
        return lines + sync(paths, hostconfig.load(paths))
    except (router.RouterError, PreviewError, HostConfigError) as exc:
        return [*lines, f"previews: {exc}"]
