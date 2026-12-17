from __future__ import annotations

import json
import shutil
from pathlib import Path

from szejo.discovery import find_szejo_paths
from szejo.doctor import run_doctor
from szejo.schemautil import format_validation_error, validate_instance

REPO_ROOT = Path(__file__).resolve().parents[1]


def _copy_szejo(tmp_path: Path) -> Path:
    dest = tmp_path / "repo"
    dest.mkdir()
    shutil.copytree(REPO_ROOT / ".szejo", dest / ".szejo")
    return dest


def test_schemas_accept_committed_examples() -> None:
    paths = find_szejo_paths(REPO_ROOT)
    cases = [
        ("service.example.json", "service.schema.json"),
        ("sandbox.example.json", "sandbox.schema.json"),
        ("environment.json", "environment.schema.json"),
        ("env.example.json", "env.schema.json"),
    ]
    for filename, schema in cases:
        raw = json.loads((REPO_ROOT / ".szejo" / filename).read_text(encoding="utf-8"))
        assert validate_instance(raw, schema, paths=paths) == []


def test_client_examples_validate() -> None:
    paths = find_szejo_paths(REPO_ROOT)
    for path in sorted((REPO_ROOT / "network" / "clients").glob("*.example.json")):
        raw = json.loads(path.read_text(encoding="utf-8"))
        assert validate_instance(raw, "client.schema.json", paths=paths) == []


def test_doctor_rejects_invalid_service(tmp_path: Path) -> None:
    root = _copy_szejo(tmp_path)
    bad = {"version": 1, "services": [{"id": "bad"}]}
    (root / ".szejo" / "service.json").write_text(json.dumps(bad), encoding="utf-8")
    rc = run_doctor(find_szejo_paths(root))
    assert rc == 1


def test_invalid_schema_error_names_file_path_and_reason(tmp_path: Path) -> None:
    root = _copy_szejo(tmp_path)
    paths = find_szejo_paths(root)
    messages = validate_instance({"version": 2}, "sandbox.schema.json", paths=paths)
    assert messages
    line = format_validation_error(root / ".szejo" / "sandbox.json", messages[0])
    assert str(root / ".szejo" / "sandbox.json") in line
    assert "/" in line
