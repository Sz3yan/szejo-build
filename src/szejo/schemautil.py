from __future__ import annotations

import contextlib
import json
import os
import tempfile
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError as JsonSchemaError
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

from szejo.discovery import SzejoPaths, find_szejo_paths

SCHEMA_DIR_NAME = "schemas"


class ContractError(Exception):
    pass


def schemas_dir(paths: SzejoPaths | None = None) -> Path:
    szejo = paths or find_szejo_paths()
    path = szejo.szejo_dir / SCHEMA_DIR_NAME
    if not path.is_dir():
        raise ContractError(f"missing schemas directory: {path}")
    return path


def dumps_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, indent=2) + "\n"


def atomic_write_text(path: Path, text: str) -> bool:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file() and path.read_text(encoding="utf-8") == text:
        return False
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise
    return True


def _load_registry(schema_root: Path) -> Registry:
    resources: list[tuple[str, Resource[Any]]] = []
    for path in sorted(schema_root.glob("*.schema.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        uri = data.get("$id") or path.name
        resources.append((uri, Resource.from_contents(data, default_specification=DRAFT202012)))
        resources.append(
            (path.name, Resource.from_contents(data, default_specification=DRAFT202012))
        )
    registry: Registry = Registry()
    for uri, resource in resources:
        registry = registry.with_resource(uri, resource)
    return registry


def load_schema(name: str, paths: SzejoPaths | None = None) -> dict[str, Any]:
    root = schemas_dir(paths)
    path = root / name
    if not path.is_file():
        raise ContractError(f"missing schema: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ContractError(f"invalid schema JSON in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ContractError(f"schema must be an object: {path}")
    return data


def validate_instance(
    instance: Any,
    schema_name: str,
    *,
    paths: SzejoPaths | None = None,
) -> list[str]:
    szejo = paths or find_szejo_paths()
    root = schemas_dir(szejo)
    schema = load_schema(schema_name, szejo)
    try:
        registry = _load_registry(root)
        validator = Draft202012Validator(schema, registry=registry)
        errors = sorted(validator.iter_errors(instance), key=lambda exc: list(exc.absolute_path))
    except JsonSchemaError as exc:
        raise ContractError(f"invalid schema {schema_name}: {exc}") from exc
    messages: list[str] = []
    for err in errors:
        json_path = "/" + "/".join(str(part) for part in err.absolute_path)
        if json_path == "/":
            json_path = "/"
        messages.append(f"{json_path}: {_safe_message(err)}")
    return messages


def _safe_message(err: Any) -> str:
    if "secrets" not in [str(part) for part in err.absolute_path]:
        return err.message
    if err.validator == "pattern" and isinstance(err.instance, str):
        return "must be a vault://service/name#vN reference, never a value"
    if err.validator == "propertyNames":
        return "secret names are UPPER_SNAKE_CASE"
    return f"invalid ({err.validator})"


def validate_json_file(
    path: Path,
    schema_name: str,
    *,
    paths: SzejoPaths | None = None,
) -> list[str]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"/: invalid JSON: {exc}"]
    except OSError as exc:
        return [f"/: cannot read file: {exc}"]
    return validate_instance(raw, schema_name, paths=paths)


def format_validation_error(path: Path, message: str) -> str:
    if ": " in message:
        json_path, reason = message.split(": ", 1)
    else:
        json_path, reason = "/", message
    return f"{path}: {json_path}: {reason}"
