from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from szejo.clients import discover_clients
from szejo.discovery import find_szejo_paths
from szejo.network import EGRESS_NAME, INGRESS_NAME, cmd_network_render, render_dir, render_network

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


def test_render_rejects_bad_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _fixture_repo(tmp_path)
    paths = find_szejo_paths(root)
    assert discover_clients(paths) == 0
    bad = root / "network" / "clients" / "broken.json"
    bad.write_text("{not-json", encoding="utf-8")
    monkeypatch.chdir(root)
    assert cmd_network_render() == 1
