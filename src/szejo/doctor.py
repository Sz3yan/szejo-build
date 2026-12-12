from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from szejo import audit
from szejo.discovery import SzejoPaths, find_szejo_paths
from szejo.schemautil import ContractError, format_validation_error, validate_json_file

FILE_SCHEMA: dict[str, str] = {
    "build.json": "build.schema.json",
    "build.example.json": "build.schema.json",
    "bot.json": "bot.schema.json",
    "bot.example.json": "bot.schema.json",
    "daemon.json": "daemon.schema.json",
    "daemon.example.json": "daemon.schema.json",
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


@dataclass(frozen=True)
class FileCheck:
    path: Path
    messages: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.messages


def check_files(szejo: SzejoPaths) -> list[FileCheck]:
    checks: list[FileCheck] = []
    for path in _candidate_files(szejo.szejo_dir):
        messages = validate_json_file(path, FILE_SCHEMA[path.name], paths=szejo)
        checks.append(FileCheck(path, tuple(messages)))
    return checks


def _record(szejo: SzejoPaths, passed: bool, files: list[str]) -> None:
    audit.append(
        audit.resolve_path(szejo.root), audit.DOCTOR_RAN, {"passed": passed, "files": files}
    )


def doctor_report(szejo: SzejoPaths) -> dict[str, Any]:
    files = [path.name for path in _candidate_files(szejo.szejo_dir)]
    try:
        checks = check_files(szejo)
    except ContractError as exc:
        report: dict[str, Any] = {
            "ok": False,
            "checks": [{"name": "contract", "ok": False, "detail": str(exc)}],
        }
    else:
        items: list[dict[str, Any]] = []
        for check in checks:
            item: dict[str, Any] = {"name": check.path.name, "ok": check.ok}
            if check.messages:
                item["detail"] = "; ".join(check.messages)
            items.append(item)
        if not items:
            items.append(
                {"name": "files", "ok": False, "detail": "no schema-mapped .szejo files present"}
            )
        report = {"ok": all(item["ok"] for item in items), "checks": items}
    _record(szejo, report["ok"], files)
    return report


def run_doctor(paths: SzejoPaths | None = None) -> int:
    szejo = paths or find_szejo_paths()
    code, checked = _check(szejo)
    try:
        _record(szejo, code == 0, checked)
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
    try:
        checks = check_files(szejo)
    except ContractError as exc:
        print(str(exc), file=sys.stderr)
        return 1, checked
    failures = [
        format_validation_error(check.path, message)
        for check in checks
        for message in check.messages
    ]
    if failures:
        for line in failures:
            print(line, file=sys.stderr)
        return 1, checked
    for check in checks:
        print(f"ok: {check.path}")
    print("doctor passed")
    return 0, checked
