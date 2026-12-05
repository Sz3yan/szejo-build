from __future__ import annotations

import sys
from pathlib import Path

from szejo.discovery import SzejoPaths, find_szejo_paths
from szejo.schemautil import ContractError, format_validation_error, validate_json_file

FILE_SCHEMA: dict[str, str] = {
    "service.json": "service.schema.json",
    "service.example.json": "service.schema.json",
    "sandbox.json": "sandbox.schema.json",
    "sandbox.example.json": "sandbox.schema.json",
    "environment.json": "environment.schema.json",
    "env.json": "env.schema.json",
    "env.example.json": "env.schema.json",
}


def _candidate_files(szejo_dir: Path) -> list[Path]:
    files: list[Path] = []
    for name in sorted(FILE_SCHEMA):
        path = szejo_dir / name
        if path.is_file():
            files.append(path)
    return files


def run_doctor(paths: SzejoPaths | None = None) -> int:
    szejo = paths or find_szejo_paths()
    candidates = _candidate_files(szejo.szejo_dir)
    if not candidates:
        print("doctor: no schema-mapped .szejo files present", file=sys.stderr)
        return 1
    failures: list[str] = []
    ok_files: list[Path] = []
    try:
        for path in candidates:
            schema_name = FILE_SCHEMA[path.name]
            messages = validate_json_file(path, schema_name, paths=szejo)
            if messages:
                for message in messages:
                    failures.append(format_validation_error(path, message))
            else:
                ok_files.append(path)
    except ContractError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if failures:
        for line in failures:
            print(line, file=sys.stderr)
        return 1
    for path in ok_files:
        print(f"ok: {path}")
    print("doctor passed")
    return 0
