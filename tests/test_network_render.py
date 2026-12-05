from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from szejo.clients import client_path, discover_clients, load_network_client
from szejo.discovery import find_szejo_paths
from szejo.network import (
    EGRESS_NAME,
    INGRESS_NAME,
    cmd_network_render,
    render_dir,
    render_ingress_config,
    render_network,
)
from szejo.schemautil import dumps_json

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


def _ingress_host_names(ingress: dict) -> list[str]:
    route_config = ingress["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0][
        "typed_config"
    ]["route_config"]
    return [host["name"] for host in route_config["virtual_hosts"]]


def test_render_byte_identical(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _fixture_repo(tmp_path)
    paths = find_szejo_paths(root)
    assert discover_clients(paths) == 0
    monkeypatch.chdir(root)
    assert render_network(paths) == 0
    out = render_dir(paths)
    first_ingress = (out / INGRESS_NAME).read_bytes()
    first_egress = (out / EGRESS_NAME).read_bytes()
    assert render_network(paths) == 0
    assert (out / INGRESS_NAME).read_bytes() == first_ingress
    assert (out / EGRESS_NAME).read_bytes() == first_egress
    ingress = json.loads(first_ingress)
    listen = ingress["static_resources"]["listeners"][0]["address"]["socket_address"]
    assert listen["address"] == "127.0.0.1"


def test_render_skips_pending_public_includes_approved(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    root = _fixture_repo(tmp_path)
    paths = find_szejo_paths(root)
    assert discover_clients(paths) == 0
    monkeypatch.chdir(root)
    assert render_network(paths) == 0
    printed = capsys.readouterr().out
    assert "skipped example-public:" in printed
    assert "approved" in printed
    pending_ingress = json.loads((render_dir(paths) / INGRESS_NAME).read_text(encoding="utf-8"))
    pending_names = _ingress_host_names(pending_ingress)
    assert "example-api" in pending_names
    assert "example-public" not in pending_names

    path = client_path(paths, "example-public")
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["public_approval"] = "approved"
    path.write_text(dumps_json(payload), encoding="utf-8")
    clients = [
        load_network_client(client_path(paths, "example-api"), paths),
        load_network_client(path, paths),
    ]
    approved_names = _ingress_host_names(json.loads(render_ingress_config(clients)))
    assert "example-public" in approved_names


def test_render_rejects_bad_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _fixture_repo(tmp_path)
    paths = find_szejo_paths(root)
    assert discover_clients(paths) == 0
    bad = root / "network" / "clients" / "broken.json"
    bad.write_text("{not-json", encoding="utf-8")
    monkeypatch.chdir(root)
    assert cmd_network_render() == 1
