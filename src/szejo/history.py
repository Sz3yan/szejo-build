from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Callable
from typing import Any

from szejo import apps, audit, builder, previews, production
from szejo.apps import AppError
from szejo.discovery import SzejoDiscoveryError, SzejoPaths, find_szejo_paths
from szejo.schemautil import ContractError

Runner = Callable[[list[str]], int]


class HistoryError(Exception):
    pass


def _when(event: dict[str, Any]) -> str:
    recorded = str(event.get("recorded_at", ""))
    return recorded[:16].replace("T", " ") + " UTC" if recorded else "?"


def _sha(value: Any) -> str:
    return str(value)[:7] if value else "-"


def describe(event: dict[str, Any]) -> str | None:
    data = event.get("data") or {}
    action = event.get("action")
    if action == audit.DEPLOY_APPLIED and data.get("kind") == "promote":
        replaces = f", replacing {_sha(data.get('replaces'))}" if data.get("replaces") else ""
        return (
            f"approved     {_sha(data.get('commit'))}  from {data.get('branch')}"
            f"  by {data.get('approved_by')}{replaces}"
        )
    if action == audit.RELEASE_HEALTHY:
        return f"live         {_sha(data.get('commit'))}  /health {data.get('health')}"
    if action == audit.RELEASE_ROLLED_BACK and data.get("reason") == "by hand":
        return (
            f"rolled back  {_sha(data.get('commit'))}  back to {_sha(data.get('kept'))}"
            f"  by {data.get('approved_by')}"
        )
    if action == audit.RELEASE_ROLLED_BACK:
        kept = _sha(data.get("kept")) if data.get("kept") else "nothing"
        return f"refused      {_sha(data.get('commit'))}  {data.get('reason')}, kept {kept}"
    return None


def deploy_lines(paths: SzejoPaths, app: str) -> list[str]:
    log = audit.resolve_path(paths.root)
    events = [e for e in audit.read_events(log) if (e.get("data") or {}).get("app") == app]
    lines = [
        f"{_when(event)}  {text}"
        for event in reversed(events)
        if (text := describe(event)) is not None
    ]
    if not lines:
        lines = [f"{app} has no releases yet: szejo promote {app} <branch>"]
    check = audit.verify(log)
    if check.ok:
        lines.append(f"history is intact ✓ ({check.count} events in the audit log)")
    else:
        lines.append(f"history is broken at event {check.first_break}: {check.reason}")
    return lines


def _branch_entry(paths: SzejoPaths, app: str, branch: str) -> dict[str, Any]:
    known = {a.name for a in apps.load_apps(paths)}
    if app not in known:
        raise HistoryError(f"no app called {app!r}: run szejo status")
    entry = apps.load_state(paths, app).get("branches", {}).get(branch)
    if entry is None:
        raise HistoryError(f"{app} has no branch {branch!r}: run szejo status")
    return dict(entry)


def build_log(paths: SzejoPaths, app: str, branch: str) -> str:
    entry = _branch_entry(paths, app, branch)
    path = builder.log_path(paths, app, entry["commit"])
    if not path.is_file():
        raise HistoryError(f"{branch} {entry['commit'][:7]} has no build log yet")
    return path.read_text(encoding="utf-8")


def container_target(paths: SzejoPaths, app: str, branch: str | None) -> tuple[str, str]:
    if branch is None:
        current = production.load(paths, app).get("current")
        if not isinstance(current, dict):
            raise HistoryError(f"{app} has nothing in production yet")
        service = _service_for(paths, app, current["commit"])
        return current["project"], service
    entry = _branch_entry(paths, app, branch)
    for project, preview in previews.load_registry(paths).items():
        if preview.get("app") == app and preview.get("branch") == branch:
            return project, _service_for(paths, app, entry["commit"])
    raise HistoryError(f"{branch} has no preview running: run szejo status")


def _service_for(paths: SzejoPaths, app: str, commit: str) -> str:
    for entry in apps.load_state(paths, app).get("branches", {}).values():
        build = entry.get("build") or {}
        if build.get("commit") == commit and build.get("service"):
            return str(build["service"])
    path = builder.compose_path(paths, app, commit)
    if path.is_file():
        saved = json.loads(path.read_text(encoding="utf-8"))
        for name, spec in (saved.get("config", {}).get("services") or {}).items():
            if spec.get("build"):
                return str(name)
    raise HistoryError(f"cannot tell which service of {commit[:7]} is the app")


def _run(args: list[str]) -> int:
    try:
        return subprocess.run(args, check=False).returncode
    except KeyboardInterrupt:
        return 0


def logs(
    paths: SzejoPaths,
    app: str,
    branch: str | None,
    *,
    follow: bool,
    build: bool,
    lines: int,
    run: Runner = _run,
) -> int:
    if build:
        if branch is None:
            raise HistoryError("--build needs a branch: szejo logs <app> <branch> --build")
        sys.stdout.write(build_log(paths, app, branch))
        return 0
    project, service = container_target(paths, app, branch)
    args = ["docker", "compose", "-p", project, "logs", "--no-log-prefix", "--tail", str(lines)]
    if follow:
        args.append("--follow")
    return run([*args, service])


ERRORS = (HistoryError, AppError, ContractError, SzejoDiscoveryError, audit.AuditError, OSError)


def cmd_deploys(app: str) -> int:
    try:
        paths = find_szejo_paths()
        if app not in {a.name for a in apps.load_apps(paths)}:
            raise HistoryError(f"no app called {app!r}: run szejo status")
        print("\n".join(deploy_lines(paths, app)))
    except ERRORS as exc:
        print(f"deploys: {exc}", file=sys.stderr)
        return 1
    return 0


def cmd_logs(app: str, branch: str | None, follow: bool, build: bool, lines: int) -> int:
    try:
        paths = find_szejo_paths()
        return logs(paths, app, branch, follow=follow, build=build, lines=lines)
    except ERRORS as exc:
        print(f"logs: {exc}", file=sys.stderr)
        return 1
