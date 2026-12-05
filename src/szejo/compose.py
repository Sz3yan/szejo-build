from __future__ import annotations

import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from shutil import which

from szejo.discovery import SzejoPaths, find_szejo_paths
from szejo.secrets import check_secrets, load_secret_env

COMPOSE_FILENAME = "szejo-build.docker-compose.yaml"


class ComposeError(Exception):
    pass


@dataclass(frozen=True)
class ComposePaths:
    root: Path
    compose_file: Path
    szejo: SzejoPaths


def resolve_compose_paths(start: Path | None = None) -> ComposePaths:
    szejo = find_szejo_paths(start)
    compose_file = szejo.root / COMPOSE_FILENAME
    if not compose_file.is_file():
        raise ComposeError(f"missing compose file: {compose_file}")
    return ComposePaths(root=szejo.root, compose_file=compose_file, szejo=szejo)


def _require_docker_compose() -> None:
    if which("docker") is None:
        raise ComposeError("required tool not found on PATH: docker")
    probe = subprocess.run(
        ["docker", "compose", "version"],
        capture_output=True,
        text=True,
        check=False,
    )
    if probe.returncode != 0:
        raise ComposeError("docker compose plugin is required")


def _compose_cmd(paths: ComposePaths, *args: str) -> list[str]:
    return [
        "docker",
        "compose",
        "-f",
        str(paths.compose_file),
        "--project-directory",
        str(paths.root),
        *args,
    ]


def _run_compose(
    paths: ComposePaths,
    args: list[str],
    *,
    env: dict[str, str] | None = None,
) -> int:
    _require_docker_compose()
    merged = os.environ.copy()
    if env:
        merged.update(env)
    result = subprocess.run(
        _compose_cmd(paths, *args),
        cwd=str(paths.root),
        env=merged,
        check=False,
    )
    return int(result.returncode)


def up_stack() -> int:
    paths = resolve_compose_paths()
    check_rc = check_secrets()
    sys.stdout.flush()
    sys.stderr.flush()
    if check_rc != 0:
        return check_rc
    secret_env = load_secret_env()
    return _run_compose(paths, ["up", "-d", "--wait"], env=secret_env)


def down_stack() -> int:
    paths = resolve_compose_paths()
    return _run_compose(paths, ["down", "--remove-orphans"])


def status_stack() -> int:
    paths = resolve_compose_paths()
    return _run_compose(paths, ["ps"])
