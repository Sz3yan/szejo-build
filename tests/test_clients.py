from __future__ import annotations

import json
import shutil
from pathlib import Path

from szejo.clients import (
    client_path,
    discover_clients,
    load_network_client,
    register_client,
)
from szejo.discovery import find_szejo_paths

REPO_ROOT = Path(__file__).resolve().parents[1]


def _fixture_repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    shutil.copytree(REPO_ROOT / ".szejo", root / ".szejo")
    example = REPO_ROOT / ".szejo" / "service.example.json"
    service = json.loads(example.read_text(encoding="utf-8"))
    (root / ".szejo" / "service.json").write_text(
        json.dumps(service, indent=2) + "\n",
        encoding="utf-8",
    )
    return root


def test_discover_idempotent_and_byte_identical(tmp_path: Path) -> None:
    root = _fixture_repo(tmp_path)
    paths = find_szejo_paths(root)
    assert discover_clients(paths) == 0
    first = {
        path.name: path.read_bytes()
        for path in sorted((root / "network" / "clients").glob("*.json"))
        if not path.name.endswith(".example.json")
    }
    assert first
    assert discover_clients(paths) == 0
    second = {
        path.name: path.read_bytes()
        for path in sorted((root / "network" / "clients").glob("*.json"))
        if not path.name.endswith(".example.json")
    }
    assert first == second


def test_discover_survives_crash_temp_file(tmp_path: Path) -> None:
    root = _fixture_repo(tmp_path)
    paths = find_szejo_paths(root)
    assert discover_clients(paths) == 0
    target = client_path(paths, "example-api")
    before = target.read_bytes()
    junk = target.parent / f".{target.name}.crash.tmp"
    junk.write_text("{not-json", encoding="utf-8")
    assert discover_clients(paths) == 0
    assert target.read_bytes() == before
    assert junk.exists()


def test_public_stays_pending_on_discover_and_register(tmp_path: Path) -> None:
    root = _fixture_repo(tmp_path)
    paths = find_szejo_paths(root)
    assert discover_clients(paths) == 0
    public = load_network_client(client_path(paths, "example-public"), paths)
    assert public.exposure == "public"
    assert public.public_approval == "pending"
    assert register_client("example-public", paths) == 0
    again = load_network_client(client_path(paths, "example-public"), paths)
    assert again.public_approval == "pending"
    payload = json.loads(client_path(paths, "example-public").read_text(encoding="utf-8"))
    payload["public_approval"] = "approved"
    client_path(paths, "example-public").write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    assert discover_clients(paths) == 0
    preserved = load_network_client(client_path(paths, "example-public"), paths)
    assert preserved.public_approval == "approved"


def test_approval_resets_when_target_changes(tmp_path: Path) -> None:
    root = _fixture_repo(tmp_path)
    paths = find_szejo_paths(root)
    assert discover_clients(paths) == 0
    path = client_path(paths, "example-public")
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["public_approval"] = "approved"
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    service_path = root / ".szejo" / "service.json"
    service = json.loads(service_path.read_text(encoding="utf-8"))
    for entry in service["services"]:
        if entry["id"] == "example-public":
            entry["port"] = 9443
            entry["address"] = "public2.example.ts.net"
            entry["routes"] = [{"prefix": "/v2"}]
    service_path.write_text(json.dumps(service, indent=2) + "\n", encoding="utf-8")
    assert discover_clients(paths) == 0
    reset = load_network_client(path, paths)
    assert reset.public_approval == "pending"
    assert reset.port == 9443
    assert reset.address == "public2.example.ts.net"


def test_missing_service_marked_not_deleted(tmp_path: Path) -> None:
    root = _fixture_repo(tmp_path)
    paths = find_szejo_paths(root)
    assert discover_clients(paths) == 0
    service_path = root / ".szejo" / "service.json"
    service = json.loads(service_path.read_text(encoding="utf-8"))
    service["services"] = [s for s in service["services"] if s["id"] != "example-api"]
    service_path.write_text(json.dumps(service, indent=2) + "\n", encoding="utf-8")
    assert discover_clients(paths) == 0
    missing_path = client_path(paths, "example-api")
    assert missing_path.is_file()
    missing = load_network_client(missing_path, paths)
    assert missing.status == "missing"


def test_register_one_id(tmp_path: Path) -> None:
    root = _fixture_repo(tmp_path)
    paths = find_szejo_paths(root)
    assert register_client("example-api", paths) == 0
    assert client_path(paths, "example-api").is_file()
    assert not client_path(paths, "example-public").is_file()
