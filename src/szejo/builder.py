from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from szejo import apps, deploy
from szejo.apps import App
from szejo.discovery import SzejoPaths
from szejo.schemautil import atomic_write_text, dumps_json

COMPOSE_NAMES = ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml")
BUILD_TIMEOUT = 1800
MESSAGE_CHARS = 200
AUTHOR_CHARS = 100


class BuildError(Exception):
    pass


@dataclass(frozen=True)
class WebService:
    name: str
    context: Path
    dockerfile: str
    target: str | None
    args: dict[str, str]
    port: int


def builds_dir(paths: SzejoPaths, app: str) -> Path:
    return paths.szejo_dir / "state" / app / "builds"


def log_path(paths: SzejoPaths, app: str, commit: str) -> Path:
    return builds_dir(paths, app) / f"{commit}.log"


def about_path(paths: SzejoPaths, app: str, commit: str) -> Path:
    return builds_dir(paths, app) / f"{commit}.about.json"


def about(paths: SzejoPaths, app: str, commit: str) -> dict[str, str | None]:
    path = about_path(paths, app, commit)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"message": None, "author": None}
    return {
        key: data[key] if isinstance(data.get(key), str) and data[key] else None
        for key in ("message", "author")
    }


def image_ref(app: str, commit: str) -> str:
    return f"szejo-{app}:{commit[:12]}"


def _run(args: list[str], *, cwd: Path, log: list[str], timeout: int = 300) -> str:
    log.append("$ " + " ".join(args))
    try:
        result = subprocess.run(
            args,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env={"GIT_TERMINAL_PROMPT": "0", **_base_env()},
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise BuildError(f"{args[0]} could not run: {exc}") from exc
    output = (result.stdout or "") + (result.stderr or "")
    if output:
        log.append(output.rstrip("\n"))
    if result.returncode != 0:
        raise BuildError(f"{' '.join(args[:3])} exited {result.returncode}")
    return result.stdout or ""


def _base_env() -> dict[str, str]:
    keep = ("PATH", "HOME", "DOCKER_HOST", "DOCKER_CONFIG", "SSL_CERT_FILE", "HTTPS_PROXY")
    return {key: os.environ[key] for key in keep if key in os.environ}


def checkout(app: App, branch: str, commit: str, dest: Path, log: list[str]) -> dict[str, str]:
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    _run(["git", "init", "-q"], cwd=dest, log=log)
    _run(
        ["git", "fetch", "-q", "--depth", "1", apps.repo_url(app.repo), f"refs/heads/{branch}"],
        cwd=dest,
        log=log,
    )
    fetched = _run(["git", "rev-parse", "FETCH_HEAD"], cwd=dest, log=log).strip()
    if fetched != commit:
        raise BuildError(f"{branch} moved to {fetched[:7]} while building {commit[:7]}")
    _run(["git", "checkout", "-q", "FETCH_HEAD"], cwd=dest, log=log)
    shown = _run(["git", "log", "-1", "--format=%s%x00%an", "FETCH_HEAD"], cwd=dest, log=log)
    shutil.rmtree(dest / ".git")
    message, _, author = shown.strip("\n").partition("\0")
    return {"message": message[:MESSAGE_CHARS], "author": author[:AUTHOR_CHARS]}


def compose_file(source: Path) -> Path:
    for name in COMPOSE_NAMES:
        if (source / name).is_file():
            return source / name
    raise BuildError("no compose.yaml or docker-compose.yml at the repo root")


def compose_path(paths: SzejoPaths, app: str, commit: str) -> Path:
    return builds_dir(paths, app) / f"{commit}.compose.json"


def compose_config(source: Path, log: list[str]) -> dict[str, Any]:
    file = compose_file(source)
    raw = _run(
        [
            "docker",
            "compose",
            "-f",
            str(file),
            "--project-directory",
            str(source),
            "config",
            "--format",
            "json",
        ],
        cwd=source,
        log=log,
    )
    try:
        config = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise BuildError("docker compose config did not return JSON") from exc
    if not isinstance(config, dict):
        raise BuildError("docker compose config did not return an object")
    return config


def pick_web_service(source: Path, config: dict[str, Any]) -> WebService:
    services: dict[str, Any] = config.get("services") or {}
    built = sorted(name for name, spec in services.items() if spec.get("build"))
    if len(built) != 1:
        raise BuildError(
            f"the compose file needs exactly one service with a build section, found {len(built)}"
        )
    name = built[0]
    spec = services[name]
    build = spec["build"] if isinstance(spec["build"], dict) else {"context": spec["build"]}
    context = Path(build.get("context") or ".")
    context = (context if context.is_absolute() else source / context).resolve()
    if not context.is_relative_to(source.resolve()):
        raise BuildError("the build context must stay inside the repo")
    return WebService(
        name=name,
        context=context,
        dockerfile=str(build.get("dockerfile") or "Dockerfile"),
        target=build.get("target"),
        args={str(k): str(v) for k, v in (build.get("args") or {}).items() if v is not None},
        port=_container_port(spec),
    )


def _container_port(spec: dict[str, Any]) -> int:
    for entry in [*(spec.get("expose") or []), *(spec.get("ports") or [])]:
        value = entry.get("target") if isinstance(entry, dict) else str(entry).split("/")[0]
        value = str(value).rsplit(":", 1)[-1]
        if str(value).isdigit():
            return int(value)
    raise BuildError("the web service needs expose: or ports: with the port it listens on")


def docker_build(app: str, commit: str, service: WebService, log: list[str]) -> str:
    ref = image_ref(app, commit)
    args = [
        "docker",
        "build",
        "--label",
        f"szejo.app={app}",
        "--label",
        f"szejo.commit={commit}",
        "-t",
        ref,
        "-f",
        str(service.context / service.dockerfile),
    ]
    if service.target:
        args += ["--target", service.target]
    for key, value in sorted(service.args.items()):
        args += ["--build-arg", f"{key}={value}"]
    _run([*args, str(service.context)], cwd=service.context, log=log, timeout=BUILD_TIMEOUT)
    return _run(
        ["docker", "image", "inspect", "--format", "{{.Id}}", ref], cwd=service.context, log=log
    ).strip()


def build_commit(paths: SzejoPaths, app: App, branch: str, commit: str) -> dict[str, Any]:
    started = time.monotonic()
    log: list[str] = [f"build {app.name} {branch} {commit}"]
    source = paths.szejo_dir / "state" / app.name / "src" / commit
    result: dict[str, Any] = {"commit": commit, "status": "failed"}
    try:
        found = checkout(app, branch, commit, source, log)
        atomic_write_text(about_path(paths, app.name, commit), dumps_json(found))
        findings = deploy.gitleaks_scan(source, [source])
        if findings:
            result["status"] = "blocked"
            result["findings"] = [
                {"file": f.file, "line": f.line, "rule": f.rule} for f in findings
            ]
            log.append("secret scan found possible secrets, values hidden:")
            log += [f"  {f.file}:{f.line}  {f.rule}" for f in findings]
        else:
            log.append("secret scan: nothing found")
            config = compose_config(source, log)
            service = pick_web_service(source, config)
            digest = docker_build(app.name, commit, service, log)
            atomic_write_text(
                compose_path(paths, app.name, commit),
                dumps_json({"source": str(source), "config": config}),
            )
            result.update(
                status="built",
                image=image_ref(app.name, commit),
                digest=digest,
                service=service.name,
                port=service.port,
            )
    except (BuildError, deploy.DeployError) as exc:
        result["error"] = str(exc)
        log.append(f"error: {exc}")
    finally:
        shutil.rmtree(source, ignore_errors=True)
    result["seconds"] = round(time.monotonic() - started)
    result["finished_at"] = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    atomic_write_text(log_path(paths, app.name, commit), "\n".join(log) + "\n")
    _record(paths, app.name, branch, result)
    return result


def _record(paths: SzejoPaths, app: str, branch: str, result: dict[str, Any]) -> None:
    state = apps.load_state(paths, app)
    entry = state.get("branches", {}).get(branch)
    if entry is None or entry.get("commit") != result["commit"]:
        return
    entry["build"] = result
    atomic_write_text(apps.state_path(paths, app), dumps_json(state))


def build_pending(paths: SzejoPaths) -> list[tuple[str, str, dict[str, Any]]]:
    done: list[tuple[str, str, dict[str, Any]]] = []
    for app in apps.load_apps(paths):
        branches = apps.load_state(paths, app.name).get("branches", {})
        for branch, entry in sorted(branches.items()):
            if entry.get("build", {}).get("commit") == entry.get("commit"):
                continue
            done.append((app.name, branch, build_commit(paths, app, branch, entry["commit"])))
    return done


def describe(app: str, branch: str, result: dict[str, Any]) -> str:
    sha = result["commit"][:7]
    status = result["status"]
    if status == "built":
        detail = f"built {result['image']} in {result['seconds']}s"
    elif status == "blocked":
        detail = f"blocked: {len(result.get('findings', []))} possible secret(s), see szejo logs"
    else:
        detail = f"failed: {result.get('error', 'unknown error')}"
    return f"{app}  {branch}  {sha}  {detail}"


def watch_hook(paths: SzejoPaths) -> list[str]:
    return [describe(app, branch, result) for app, branch, result in build_pending(paths)]
