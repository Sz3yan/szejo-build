from __future__ import annotations

import getpass
import json
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from szejo import apps, audit, builder, hostconfig, previews, production
from szejo.apps import AppError
from szejo.discovery import SzejoDiscoveryError, SzejoPaths, find_szejo_paths
from szejo.hostconfig import HostConfig, HostConfigError
from szejo.previews import PreviewError, Runtime
from szejo.router import Route, RouterError
from szejo.schemautil import ContractError, atomic_write_text, dumps_json

CHECK_LABEL = "szejo-check"

Ask = Callable[[str], str]
Say = Callable[[str], None]


class PromoteError(Exception):
    pass


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _app(paths: SzejoPaths, name: str) -> apps.App:
    for app in apps.load_apps(paths):
        if app.name == name:
            return app
    raise PromoteError(f"no app called {name!r}: run szejo status")


def release_for(paths: SzejoPaths, app: apps.App, branch: str) -> dict[str, Any]:
    entry = apps.load_state(paths, app.name).get("branches", {}).get(branch)
    if entry is None:
        raise PromoteError(f"{app.name} has no branch {branch!r} yet: run szejo status")
    build = entry.get("build") or {}
    if build.get("commit") != entry.get("commit"):
        raise PromoteError(f"{branch} {entry['commit'][:7]} has not been built yet")
    if build.get("status") != "built":
        raise PromoteError(f"{branch} {entry['commit'][:7]} did not build: run szejo status")
    preview = entry.get("preview") or {}
    return {
        "branch": branch,
        "commit": entry["commit"],
        "image": build["image"],
        "digest": build.get("digest", ""),
        "port": int(build["port"]),
        "project": production.project_name(app.name, entry["commit"]),
        "preview": preview.get("status") if preview.get("commit") == entry["commit"] else None,
    }


def plan_lines(app: str, release: dict[str, Any], current: dict[str, Any] | None) -> list[str]:
    preview = {"healthy": "healthy ✓", "unhealthy": "healthy ✗"}.get(
        str(release.get("preview")), "not running"
    )
    replaces = (
        f"{current['commit'][:7]} ({current['branch']}, live since {current['promoted_at']})"
        if current
        else "nothing yet, this is the first release"
    )
    return [
        f"promote {app}  {release['branch']} → production",
        f"  commit    {release['commit'][:7]}",
        f"  image     {release['image']}  {release['digest'][:19]}",
        f"  preview   {preview}",
        f"  replaces  {replaces}",
    ]


def switch(
    paths: SzejoPaths,
    config: HostConfig,
    app: str,
    release: dict[str, Any],
    runtime: Runtime,
) -> int:
    project = release["project"]
    file = production.runtime_path(paths, app, release["commit"])
    if not file.is_file():
        saved_path = builder.compose_path(paths, app, release["commit"])
        if not saved_path.is_file():
            raise PromoteError(f"the build of {release['commit'][:7]} is gone; push it again")
        saved = json.loads(saved_path.read_text(encoding="utf-8"))
        document = previews.runtime_config(
            saved, app, release["branch"], release["commit"], project
        )
        atomic_write_text(file, dumps_json(document))
    runtime.prepare()
    runtime.up(project, file)
    check_host = config.app_host(app, CHECK_LABEL)
    check = Route(host=check_host, cluster=project, target=project, port=release["port"])
    runtime.route(paths, config, previews.all_routes(paths, config, check))
    status = previews.wait_healthy(config, check_host, runtime)
    return status


def _go_live(
    paths: SzejoPaths,
    config: HostConfig,
    app: str,
    release: dict[str, Any],
    runtime: Runtime,
    say: Say,
) -> bool:
    state = production.load(paths, app)
    current = state.get("current")
    status = switch(paths, config, app, release, runtime)
    if not 200 <= status < 300:
        if not current or current["project"] != release["project"]:
            runtime.down(release["project"])
        runtime.route(paths, config, previews.all_routes(paths, config))
        answer = status or "no answer"
        say(f"/health gave {answer}, so production stays on the version it had")
        audit.append(
            audit.resolve_path(paths.root),
            audit.RELEASE_ROLLED_BACK,
            {
                "app": app,
                "commit": release["commit"],
                "kept": current["commit"] if current else None,
                "reason": f"health check gave {answer}",
            },
        )
        return False
    live = {k: v for k, v in release.items() if k != "preview"}
    state["current"] = live
    if current and current["commit"] != live["commit"]:
        state["previous"] = [current, *state.get("previous", [])]
    production.save(paths, app, state)
    runtime.route(paths, config, previews.all_routes(paths, config))
    if current and current["project"] != live["project"]:
        try:
            runtime.down(current["project"])
        except PreviewError as exc:
            say(f"the old version is still running: {exc}")
    audit.append(
        audit.resolve_path(paths.root),
        audit.RELEASE_HEALTHY,
        {"app": app, "commit": live["commit"], "health": status},
    )
    return True


def promote(
    paths: SzejoPaths,
    config: HostConfig,
    app_name: str,
    branch: str,
    *,
    ask: Ask,
    say: Say,
    runtime: Runtime | None = None,
) -> int:
    runtime = runtime or Runtime()
    app = _app(paths, app_name)
    release = release_for(paths, app, branch)
    current = production.load(paths, app.name).get("current")
    if current and current["commit"] == release["commit"]:
        say(f"{release['commit'][:7]} is already live at {config.url(config.app_host(app.name))}")
        return 0
    for line in plan_lines(app.name, release, current):
        say(line)
    if ask(f"type {app.name} to approve: ").strip() != app.name:
        say("not approved, nothing changed")
        return 1
    approver = f"{getpass.getuser()} on this host"
    release["promoted_at"] = _now()
    release["approved_by"] = approver
    audit.append(
        audit.resolve_path(paths.root),
        audit.DEPLOY_APPLIED,
        {
            "app": app.name,
            "branch": branch,
            "commit": release["commit"],
            "image": release["image"],
            "digest": release["digest"],
            "replaces": current["commit"] if current else None,
            "approved_by": approver,
            "kind": "promote",
        },
    )
    if not _go_live(paths, config, app.name, release, runtime, say):
        return 1
    say(f"live at {config.url(config.app_host(app.name))}")
    return 0


def rollback(
    paths: SzejoPaths,
    config: HostConfig,
    app_name: str,
    *,
    ask: Ask,
    say: Say,
    runtime: Runtime | None = None,
) -> int:
    runtime = runtime or Runtime()
    app = _app(paths, app_name)
    state = production.load(paths, app.name)
    current, previous = state.get("current"), state.get("previous", [])
    if not current or not previous:
        raise PromoteError(f"{app.name} has no earlier release to go back to")
    target = previous[0]
    say(
        f"roll {app.name} back from {current['commit'][:7]} ({current['branch']}) "
        f"to {target['commit'][:7]} ({target['branch']})"
    )
    if ask(f"type {app.name} to approve: ").strip() != app.name:
        say("not approved, nothing changed")
        return 1
    status = switch(paths, config, app.name, target, runtime)
    if not 200 <= status < 300:
        runtime.down(target["project"])
        runtime.route(paths, config, previews.all_routes(paths, config))
        say(f"/health gave {status or 'no answer'}, so production stays where it was")
        return 1
    state["current"] = target
    state["previous"] = previous[1:]
    production.save(paths, app.name, state)
    runtime.route(paths, config, previews.all_routes(paths, config))
    runtime.down(current["project"])
    audit.append(
        audit.resolve_path(paths.root),
        audit.RELEASE_ROLLED_BACK,
        {
            "app": app.name,
            "commit": current["commit"],
            "kept": target["commit"],
            "reason": "by hand",
            "approved_by": f"{getpass.getuser()} on this host",
        },
    )
    say(f"back on {target['commit'][:7]} at {config.url(config.app_host(app.name))}")
    return 0


def _ask_at_terminal(prompt: str) -> str:
    if not sys.stdin.isatty():
        raise PromoteError("approval needs a person at this terminal")
    return input(prompt)


def _say(line: str) -> None:
    print(line, flush=True)


ERRORS = (
    PromoteError,
    PreviewError,
    RouterError,
    AppError,
    HostConfigError,
    ContractError,
    SzejoDiscoveryError,
    audit.AuditError,
    OSError,
)


def cmd_promote(app: str, branch: str) -> int:
    try:
        paths = find_szejo_paths()
        return promote(paths, hostconfig.load(paths), app, branch, ask=_ask_at_terminal, say=_say)
    except ERRORS as exc:
        print(f"promote: {exc}", file=sys.stderr)
        return 1


def cmd_rollback_app(app: str) -> int:
    try:
        paths = find_szejo_paths()
        return rollback(paths, hostconfig.load(paths), app, ask=_ask_at_terminal, say=_say)
    except ERRORS as exc:
        print(f"rollback: {exc}", file=sys.stderr)
        return 1
