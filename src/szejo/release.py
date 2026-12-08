from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any, Protocol

from szejo import audit, release_key
from szejo.clients import ClientsError, load_service_document
from szejo.discovery import SzejoPaths
from szejo.schemautil import atomic_write_text, dumps_json

RELEASES_FILE = "releases.json"
DEFAULT_WINDOW = 30.0
DEFAULT_INTERVAL = 2.0
DEFAULT_PATH = "/health"
WINDOW_ENV = "SZEJO_HEALTH_WINDOW"
INTERVAL_ENV = "SZEJO_HEALTH_INTERVAL"
PATH_ENV = "SZEJO_HEALTH_PATH"


class Health(Protocol):
    def wait(self, paths: SzejoPaths, service_id: str) -> tuple[bool, str]: ...


def releases_path(paths: SzejoPaths) -> Any:
    return paths.root / ".szejo" / RELEASES_FILE


def load(paths: SzejoPaths) -> list[dict[str, Any]]:
    path = releases_path(paths)
    if not path.is_file():
        return []
    try:
        return list(json.loads(path.read_text(encoding="utf-8"))["releases"])
    except (json.JSONDecodeError, KeyError, TypeError):
        return []


def save(paths: SzejoPaths, releases: list[dict[str, Any]]) -> None:
    path = releases_path(paths)
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(path, dumps_json({"version": 1, "releases": releases}))


def record(paths: SzejoPaths, plan: dict[str, Any], state: dict[str, Any]) -> None:
    releases = [item for item in load(paths) if item["deploy_id"] != plan["id"]]
    releases.append(
        {
            "deploy_id": plan["id"],
            "service_id": plan["service_id"],
            "plan_hash": plan["plan_hash"],
            "image_ref": plan["image"]["ref"],
            "image_digest": plan["image"]["digest"],
            "applied_at": state["applied_at"],
            "signature": state["signature"],
            "status": "current",
        }
    )
    save(paths, releases)


def mark(paths: SzejoPaths, deploy_id: str, status: str) -> None:
    save(
        paths,
        [
            {**item, "status": status} if item["deploy_id"] == deploy_id else item
            for item in load(paths)
        ],
    )


def previous(paths: SzejoPaths, deploy_id: str) -> dict[str, Any] | None:
    releases: list[dict[str, Any]] = load(paths)
    index = next((i for i, item in enumerate(releases) if item["deploy_id"] == deploy_id), None)
    if index is None:
        return None
    service_id = releases[index]["service_id"]
    for item in reversed(releases[:index]):
        if item["service_id"] == service_id and item["status"] in ("superseded", "restored"):
            found: dict[str, Any] = item
            return found
    return None


def supersede_older(paths: SzejoPaths, plan: dict[str, Any]) -> None:
    save(
        paths,
        [
            {**item, "status": "superseded"}
            if item["service_id"] == plan["service_id"]
            and item["deploy_id"] != plan["id"]
            and item["status"] in ("current", "restored")
            else item
            for item in load(paths)
        ],
    )


def verify_previous(paths: SzejoPaths, item: dict[str, Any]) -> bool:
    try:
        return release_key.verify(paths, item["plan_hash"], item["image_digest"], item["signature"])
    except release_key.ReleaseKeyError:
        return False


class HttpHealth:
    def __init__(
        self,
        window: float | None = None,
        interval: float | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.window = (
            window if window is not None else float(os.environ.get(WINDOW_ENV, DEFAULT_WINDOW))
        )
        self.interval = (
            interval
            if interval is not None
            else float(os.environ.get(INTERVAL_ENV, DEFAULT_INTERVAL))
        )
        self.sleep = sleep

    def url(self, paths: SzejoPaths, service_id: str) -> str:
        try:
            entry = load_service_document(paths).by_id().get(service_id)
        except ClientsError:
            entry = None
        if entry is None:
            raise ValueError("service is not in .szejo/service.json")
        path = os.environ.get(PATH_ENV, DEFAULT_PATH)
        return f"http://{entry.address}:{entry.port}{path}"

    def probe(self, url: str) -> str | None:
        try:
            with urllib.request.urlopen(url, timeout=5) as response:
                return None if 200 <= response.status < 300 else f"status {response.status}"
        except urllib.error.HTTPError as exc:
            return f"status {exc.code}"
        except (urllib.error.URLError, OSError) as exc:
            return f"unreachable: {type(exc).__name__}"

    def wait(self, paths: SzejoPaths, service_id: str) -> tuple[bool, str]:
        try:
            url = self.url(paths, service_id)
        except ValueError as exc:
            return False, str(exc)
        waited = 0.0
        reason = "no probe ran"
        while True:
            failure = self.probe(url)
            if failure is None:
                return True, "healthy"
            reason = failure
            if waited >= self.window:
                return False, reason
            self.sleep(self.interval)
            waited += self.interval


def append_event(paths: SzejoPaths, action: str, data: dict[str, Any]) -> dict[str, Any]:
    return audit.append(audit.resolve_path(paths.root), action, data)
