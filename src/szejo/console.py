from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from szejo import apps, builder, hostconfig, metrics, previews, production
from szejo.discovery import SzejoPaths
from szejo.hostconfig import HostConfig

LOG_LINES = 40
HEALTH_HOURS = 24
RELEASE_FIELDS = ("commit", "branch", "promoted_at")

Probe = Callable[[str, str], int]


def _release(paths: SzejoPaths, app: str, entry: dict[str, Any]) -> dict[str, Any]:
    found = {name: entry[name] for name in RELEASE_FIELDS}
    found.update(builder.about(paths, app, entry["commit"]))
    return found


def _health(samples: list[dict[str, Any]], project: str) -> dict[str, Any] | None:
    data = metrics.window(samples, project)
    if data is None:
        return None
    return {
        "hours": HEALTH_HOURS,
        "requests": int(data["rq"]),
        "error_rate": data["errors"],
        "p95_ms": data["p95"],
    }


def _build(info: dict[str, Any]) -> tuple[str, int | None]:
    build = info.get("build")
    if not isinstance(build, dict) or build.get("commit") != info["commit"]:
        return "waiting", None
    status = build.get("status")
    return (status if status in ("built", "blocked") else "failed"), build.get("seconds")


def _preview(info: dict[str, Any]) -> str | None:
    preview = info.get("preview")
    if not isinstance(preview, dict) or preview.get("commit") != info["commit"]:
        return None
    status = preview.get("status")
    return status if status in apps.PREVIEW_WORDS else None


def _log(paths: SzejoPaths, app: str, commit: str) -> list[str]:
    path = builder.log_path(paths, app, commit)
    if not path.is_file():
        return []
    return path.read_text(encoding="utf-8").splitlines()[-LOG_LINES:]


def _branch(
    paths: SzejoPaths, config: HostConfig, app: str, name: str, info: dict[str, Any]
) -> dict[str, Any]:
    build, seconds = _build(info)
    preview = _preview(info)
    label = info.get("label") or apps.label_for(name)
    return {
        "branch": name,
        "commit": info["commit"],
        **builder.about(paths, app, info["commit"]),
        "seen_at": info["seen_at"],
        "build": build,
        "build_seconds": seconds,
        "preview": preview,
        "preview_address": config.url(config.app_host(app, label)) if preview else None,
        "log": _log(paths, app, info["commit"]),
    }


def _app(
    paths: SzejoPaths,
    config: HostConfig,
    app: apps.App,
    samples: list[dict[str, Any]],
    probe: Probe,
) -> dict[str, Any]:
    state = production.load(paths, app.name)
    current = state["current"] if isinstance(state["current"], dict) else None
    host = config.app_host(app.name)
    up = None
    if current is not None:
        status = probe(previews.health_url(config), host)
        up = 200 <= status < 300
    branches: dict[str, Any] = apps.load_state(paths, app.name).get("branches", {})
    order = sorted(branches, key=lambda name: (name != app.production_branch, name))
    return {
        "name": app.name,
        "repo": app.repo,
        "production_branch": app.production_branch,
        "address": config.url(host),
        "live": _release(paths, app.name, current) if current else None,
        "up": up,
        "kept": [_release(paths, app.name, entry) for entry in state["previous"]],
        "health": _health(samples, current["project"]) if current else None,
        "branches": [_branch(paths, config, app.name, name, branches[name]) for name in order],
    }


def app_list(paths: SzejoPaths, probe: Probe) -> dict[str, Any]:
    found = apps.load_apps(paths)
    if not found:
        return {"apps": []}
    config = hostconfig.load(paths)
    samples = metrics.load_samples(paths, datetime.now(UTC) - timedelta(hours=HEALTH_HOURS))
    return {"apps": [_app(paths, config, app, samples, probe) for app in found]}
