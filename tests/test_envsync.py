from __future__ import annotations

import json
import shutil
from pathlib import Path

from szejo.discovery import find_szejo_paths
from szejo.envsync import COMPOSE_ENV_NAME, sync_env

REPO_ROOT = Path(__file__).resolve().parents[1]


def _fixture_repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    shutil.copytree(REPO_ROOT / ".szejo", root / ".szejo")
    return root


def test_env_sync_idempotent(tmp_path: Path) -> None:
    root = _fixture_repo(tmp_path)
    paths = find_szejo_paths(root)
    assert sync_env(paths) == 0
    target = root / COMPOSE_ENV_NAME
    first = target.read_bytes()
    assert b"SZEJO_EXAMPLE_FLAG=1" in first
    assert b"SZEJO_SERVICE_HOST=svc.example.internal" in first
    assert sync_env(paths) == 0
    assert target.read_bytes() == first


def test_env_sync_prefers_local_env_json(tmp_path: Path) -> None:
    root = _fixture_repo(tmp_path)
    local = {"SZEJO_LOCAL": "yes"}
    (root / ".szejo" / "env.json").write_text(json.dumps(local) + "\n", encoding="utf-8")
    paths = find_szejo_paths(root)
    assert sync_env(paths) == 0
    text = (root / COMPOSE_ENV_NAME).read_text(encoding="utf-8")
    assert text == "SZEJO_LOCAL=yes\n"
