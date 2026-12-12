from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from szejo.discovery import SzejoPaths
from szejo.hostconfig import HostConfig
from szejo.router import Route
from szejo.schemautil import atomic_write_text, dumps_json

KEEP_PREVIOUS = 5


def state_path(paths: SzejoPaths, app: str) -> Path:
    return paths.szejo_dir / "state" / app / "production.json"


def runtime_path(paths: SzejoPaths, app: str, commit: str) -> Path:
    return paths.szejo_dir / "state" / app / "production" / f"{commit}.json"


def project_name(app: str, commit: str) -> str:
    return f"szejo-{app}-prod-{commit[:7]}"


def load(paths: SzejoPaths, app: str) -> dict[str, Any]:
    path = state_path(paths, app)
    if not path.is_file():
        return {"current": None, "previous": []}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        return {"current": None, "previous": []}
    data.setdefault("current", None)
    data.setdefault("previous", [])
    return data


def save(paths: SzejoPaths, app: str, data: dict[str, Any]) -> None:
    data["previous"] = data.get("previous", [])[:KEEP_PREVIOUS]
    atomic_write_text(state_path(paths, app), dumps_json({"version": 1, **data}))


def apps_with_releases(paths: SzejoPaths) -> list[str]:
    root = paths.szejo_dir / "state"
    if not root.is_dir():
        return []
    return sorted(path.parent.name for path in root.glob("*/production.json"))


def routes(paths: SzejoPaths, config: HostConfig) -> list[Route]:
    found: list[Route] = []
    for app in apps_with_releases(paths):
        current = load(paths, app).get("current")
        if not isinstance(current, dict):
            continue
        found.append(
            Route(
                host=config.app_host(app),
                cluster=current["project"],
                target=current["project"],
                port=int(current["port"]),
            )
        )
    return found
