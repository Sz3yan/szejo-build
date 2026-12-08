from __future__ import annotations

import sys
from pathlib import Path

from szejo import audit
from szejo.discovery import SzejoPaths, find_szejo_paths
from szejo.schemautil import ContractError, format_validation_error, validate_json_file

FILE_SCHEMA: dict[str, str] = {
    "bot.json": "bot.schema.json",
    "bot.example.json": "bot.schema.json",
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
    code, checked = _check(szejo)
    try:
        audit.append(
            audit.resolve_path(szejo.root),
            audit.DOCTOR_RAN,
            {"passed": code == 0, "files": checked},
        )
    except audit.AuditError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return code


def _check(szejo: SzejoPaths) -> tuple[int, list[str]]:
    candidates = _candidate_files(szejo.szejo_dir)
    checked = [path.name for path in candidates]
    if not candidates:
        print("doctor: no schema-mapped .szejo files present", file=sys.stderr)
        return 1, checked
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
        return 1, checked
    if failures:
        for line in failures:
            print(line, file=sys.stderr)
        return 1, checked
    for path in ok_files:
        print(f"ok: {path}")
    print("doctor passed")
    return 0, checked
