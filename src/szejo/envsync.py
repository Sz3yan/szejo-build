from __future__ import annotations

import json
import sys
from pathlib import Path

from szejo.discovery import SzejoPaths, find_szejo_paths
from szejo.schemautil import (
    ContractError,
    atomic_write_text,
    format_validation_error,
    validate_instance,
)

ENV_SCHEMA = "env.schema.json"
COMPOSE_ENV_NAME = "szejo-build.env"
FORBIDDEN_KEY_PARTS = ("SECRET", "TOKEN", "PASSWORD", "PRIVATE_KEY", "AGE_KEY")


class EnvSyncError(Exception):
    pass


def compose_env_path(paths: SzejoPaths) -> Path:
    return paths.root / COMPOSE_ENV_NAME


def resolve_env_source(paths: SzejoPaths) -> Path:
    local = paths.config_path("env")
    example = paths.example_path("env")
    if local.is_file():
        return local
    if example.is_file():
        return example
    raise EnvSyncError(f"missing env config: {local} or {example}")


def load_env_map(paths: SzejoPaths) -> dict[str, str]:
    source = resolve_env_source(paths)
    try:
        raw = json.loads(source.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise EnvSyncError(f"invalid JSON in {source}: {exc}") from exc
    if not isinstance(raw, dict):
        raise EnvSyncError(f"expected JSON object in {source}")
    messages = validate_instance(raw, ENV_SCHEMA, paths=paths)
    if messages:
        raise EnvSyncError(
            "\n".join(format_validation_error(source, message) for message in messages)
        )
    values: dict[str, str] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise EnvSyncError("env values must be string keys and string values")
        upper = key.upper()
        if any(part in upper for part in FORBIDDEN_KEY_PARTS):
            raise EnvSyncError(
                f"refusing secret-like key in non-secret env file: {key} "
                "(secrets flow only through sops)"
            )
        values[key] = value
    return values


def render_env_file(values: dict[str, str]) -> str:
    lines = [f"{key}={values[key]}" for key in sorted(values)]
    return "\n".join(lines) + "\n"


def sync_env(paths: SzejoPaths | None = None) -> int:
    szejo = paths or find_szejo_paths()
    values = load_env_map(szejo)
    target = compose_env_path(szejo)
    text = render_env_file(values)
    if atomic_write_text(target, text):
        print(f"wrote {target}")
    else:
        print(f"unchanged {target}")
    return 0


def cmd_env_sync() -> int:
    try:
        return sync_env()
    except (EnvSyncError, ContractError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
