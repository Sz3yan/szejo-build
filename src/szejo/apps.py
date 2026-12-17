from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from szejo import hostconfig
from szejo.discovery import SzejoDiscoveryError, SzejoPaths, find_szejo_paths
from szejo.hostconfig import HostConfig, HostConfigError
from szejo.schemautil import ContractError, atomic_write_text, dumps_json, validate_instance

SCHEMA_NAME = "app.schema.json"
GIT_BASE_ENV = "SZEJO_GIT_BASE"
DEFAULT_GIT_BASE = "https://github.com"
DEFAULT_INTERVAL = 30.0
REPO = re.compile(r"^[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}$")
LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

LsRemote = Callable[[str, list[str], list[str]], str]


class AppError(Exception):
    pass


@dataclass(frozen=True)
class App:
    name: str
    repo: str
    production_branch: str

    def document(self) -> dict[str, Any]:
        return {
            "version": 1,
            "name": self.name,
            "repo": self.repo,
            "production_branch": self.production_branch,
        }


@dataclass(frozen=True)
class Change:
    app: str
    branch: str
    before: str | None
    after: str | None

    @property
    def kind(self) -> str:
        if self.before is None:
            return "new"
        if self.after is None:
            return "deleted"
        return "updated"


def apps_dir(paths: SzejoPaths) -> Path:
    return paths.szejo_dir / "apps"


def state_path(paths: SzejoPaths, app: str) -> Path:
    return paths.szejo_dir / "state" / app / "branches.json"


def repo_url(repo: str) -> str:
    base = os.environ.get(GIT_BASE_ENV, DEFAULT_GIT_BASE).rstrip("/")
    return f"{base}/{repo}"


def git_ls_remote(url: str, options: list[str], patterns: list[str]) -> str:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    try:
        result = subprocess.run(
            ["git", "ls-remote", *options, url, *patterns],
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise AppError(f"git ls-remote failed: {exc}") from exc
    if result.returncode != 0:
        raise AppError(
            "cannot read the repo; it may be private, which build does not support yet, "
            "or the name may be wrong"
        )
    return result.stdout


def default_branch(repo: str, ls_remote: LsRemote = git_ls_remote) -> str:
    out = ls_remote(repo_url(repo), ["--symref"], ["HEAD"])
    for line in out.splitlines():
        if line.startswith("ref: refs/heads/") and line.endswith("\tHEAD"):
            return line[len("ref: refs/heads/") : -len("\tHEAD")]
    raise AppError("the repo has no default branch yet; push one first")


def branch_heads(repo: str, ls_remote: LsRemote = git_ls_remote) -> dict[str, str]:
    heads: dict[str, str] = {}
    for line in ls_remote(repo_url(repo), ["--heads"], []).splitlines():
        sha, _, ref = line.partition("\t")
        if ref.startswith("refs/heads/") and re.fullmatch(r"[0-9a-f]{40,64}", sha):
            heads[ref[len("refs/heads/") :]] = sha
    return heads


def label_for(branch: str) -> str:
    if LABEL.match(branch):
        return branch
    slug = re.sub(r"[^a-z0-9]+", "-", branch.lower()).strip("-")[:55].strip("-") or "branch"
    digest = hashlib.sha256(branch.encode()).hexdigest()[:6]
    return f"{slug}-{digest}"


def app_name_for(repo: str) -> str:
    name = re.sub(r"[^a-z0-9]+", "-", repo.split("/", 1)[1].lower()).strip("-")[:40].strip("-")
    if not LABEL.match(name):
        raise AppError(f"cannot make an app name from {repo!r}; pass --name")
    return name


def load_app(paths: SzejoPaths, path: Path) -> App:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise AppError(f"{path}: invalid JSON: {exc}") from exc
    errors = validate_instance(data, SCHEMA_NAME, paths=paths)
    if errors:
        raise AppError(f"{path}: " + "; ".join(errors))
    return App(name=data["name"], repo=data["repo"], production_branch=data["production_branch"])


def load_apps(paths: SzejoPaths) -> list[App]:
    directory = apps_dir(paths)
    if not directory.is_dir():
        return []
    return [load_app(paths, path) for path in sorted(directory.glob("*.json"))]


def load_state(paths: SzejoPaths, app: str) -> dict[str, Any]:
    path = state_path(paths, app)
    if not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def add_app(
    paths: SzejoPaths,
    repo: str,
    *,
    name: str | None = None,
    branch: str | None = None,
    ls_remote: LsRemote = git_ls_remote,
) -> App:
    if not REPO.match(repo):
        raise AppError(f"{repo!r} is not owner/repo")
    app_name = name or app_name_for(repo)
    if not LABEL.match(app_name):
        raise AppError(f"app name {app_name!r} must be lowercase letters, digits and hyphens")
    existing = {app.name: app for app in load_apps(paths)}
    if app_name in existing and existing[app_name].repo != repo:
        raise AppError(f"app {app_name!r} already watches {existing[app_name].repo}; pass --name")
    production = branch or default_branch(repo, ls_remote)
    if production not in branch_heads(repo, ls_remote):
        raise AppError(f"branch {production!r} does not exist in {repo}")
    app = App(name=app_name, repo=repo, production_branch=production)
    errors = validate_instance(app.document(), SCHEMA_NAME, paths=paths)
    if errors:
        raise AppError("; ".join(errors))
    atomic_write_text(apps_dir(paths) / f"{app_name}.json", dumps_json(app.document()))
    return app


def poll_once(paths: SzejoPaths, ls_remote: LsRemote = git_ls_remote) -> list[Change]:
    changes: list[Change] = []
    for app in load_apps(paths):
        heads = branch_heads(app.repo, ls_remote)
        state = load_state(paths, app.name)
        before: dict[str, Any] = state.get("branches", {})
        now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        branches: dict[str, Any] = {}
        for branch, sha in sorted(heads.items()):
            old = before.get(branch)
            if old and old.get("commit") == sha:
                branches[branch] = old
                continue
            branches[branch] = {"commit": sha, "seen_at": now, "label": label_for(branch)}
            changes.append(Change(app.name, branch, old.get("commit") if old else None, sha))
        for branch in sorted(set(before) - set(heads)):
            changes.append(Change(app.name, branch, before[branch].get("commit"), None))
        atomic_write_text(
            state_path(paths, app.name),
            dumps_json({"version": 1, "checked_at": now, "branches": branches}),
        )
    return changes


def status_lines(paths: SzejoPaths, config: HostConfig) -> list[str]:
    apps = load_apps(paths)
    if not apps:
        return ["no apps yet: run szejo add owner/repo"]
    lines: list[str] = []
    for app in apps:
        branches: dict[str, Any] = load_state(paths, app.name).get("branches", {})
        rows = [_live_row(paths, app, config)]
        order = sorted(branches, key=lambda b: (b != app.production_branch, b))
        for branch in order:
            info = branches[branch]
            preview = config.app_host(app.name, info.get("label") or label_for(branch))
            shown = preview_column(info).strip()
            url = f"  → {config.url(preview)}" if shown.startswith("healthy") else ""
            rows.append((branch, info["commit"][:7], f"{build_column(info)}{url}"))
        if not branches:
            rows.append(("", "", "not checked yet: run szejo watch"))
        width = max(len(row[0]) for row in rows)
        for index, (name, sha, rest) in enumerate(rows):
            head = app.name if index == 0 else " " * len(app.name)
            lines.append(f"{head}  {name.ljust(width)}  {sha.ljust(7)}  {rest}".rstrip())
    return lines


def _live_row(paths: SzejoPaths, app: App, config: HostConfig) -> tuple[str, str, str]:
    path = paths.szejo_dir / "state" / app.name / "production.json"
    current = None
    if path.is_file():
        data = json.loads(path.read_text(encoding="utf-8"))
        current = data.get("current") if isinstance(data, dict) else None
    url = config.url(config.app_host(app.name))
    if not isinstance(current, dict):
        return ("live", "", f"nothing promoted yet: szejo promote {app.name} <branch>")
    return ("live", str(current["commit"])[:7], f"from {current['branch']}  → {url}")


def build_column(info: dict[str, Any]) -> str:
    build = info.get("build")
    if not isinstance(build, dict) or build.get("commit") != info.get("commit"):
        return "waiting to build"
    if build.get("status") == "built":
        return f"secrets ✓ build ✓ {build.get('seconds', 0)}s{preview_column(info)}"
    if build.get("status") == "blocked":
        return "secrets ✗ blocked"
    return "secrets ✓ build ✗"


PREVIEW_WORDS = {
    "healthy": "  healthy ✓",
    "unhealthy": "  healthy ✗",
    "starting": "  starting",
    "queued": "  waiting: 3 previews max",
    "failed": "  preview ✗",
}


def preview_column(info: dict[str, Any]) -> str:
    preview = info.get("preview")
    if not isinstance(preview, dict) or preview.get("commit") != info.get("commit"):
        return ""
    return PREVIEW_WORDS.get(str(preview.get("status")), "")


def _paths_and_config() -> tuple[SzejoPaths, HostConfig]:
    paths = find_szejo_paths()
    return paths, hostconfig.load(paths)


def cmd_add(repo: str, name: str | None, branch: str | None) -> int:
    try:
        paths, config = _paths_and_config()
        app = add_app(paths, repo, name=name, branch=branch)
    except (AppError, HostConfigError, ContractError, SzejoDiscoveryError) as exc:
        print(f"add: {exc}", file=sys.stderr)
        return 1
    print(f"production  {config.url(config.app_host(app.name))}      ({app.production_branch})")
    print(f"previews    {config.url(config.app_host(app.name, '<branch>'))}")
    print("watching    every branch while szejo watch runs")
    return 0


def cmd_status() -> int:
    try:
        paths, config = _paths_and_config()
        lines = status_lines(paths, config)
    except (AppError, HostConfigError, ContractError, SzejoDiscoveryError) as exc:
        print(f"status: {exc}", file=sys.stderr)
        return 1
    print("\n".join(lines))
    return 0


def cmd_watch(
    interval: float, once: bool, after_poll: Callable[[SzejoPaths], list[str]] | None = None
) -> int:
    try:
        paths, _ = _paths_and_config()
    except (HostConfigError, ContractError, SzejoDiscoveryError) as exc:
        print(f"watch: {exc}", file=sys.stderr)
        return 1
    if not once:
        print(f"watching {len(load_apps(paths))} app(s) every {interval:g}s", flush=True)
    while True:
        try:
            for change in poll_once(paths):
                sha = (change.after or change.before or "")[:7]
                print(f"{change.app}  {change.branch}  {sha}  {change.kind}", flush=True)
            for line in after_poll(paths) if after_poll else []:
                print(line, flush=True)
        except (AppError, ContractError, OSError) as exc:
            print(f"watch: {exc}", file=sys.stderr, flush=True)
            if once:
                return 1
        if once:
            return 0
        try:
            time.sleep(interval)
        except KeyboardInterrupt:
            return 0
