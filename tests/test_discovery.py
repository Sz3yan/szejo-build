from __future__ import annotations

from pathlib import Path

import pytest

from szejo.discovery import SzejoDiscoveryError, find_szejo_paths

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_find_szejo_paths_from_repo() -> None:
    paths = find_szejo_paths(REPO_ROOT)
    assert paths.root == REPO_ROOT
    assert paths.szejo_dir == REPO_ROOT / ".szejo"
    assert paths.config_path("environment").is_file()
    assert paths.example_path("service").is_file()
    assert paths.example_path("sandbox").is_file()


def test_find_szejo_paths_from_nested_cwd(tmp_path: Path) -> None:
    nested = tmp_path / "a" / "b"
    nested.mkdir(parents=True)
    (tmp_path / ".szejo").mkdir()
    paths = find_szejo_paths(nested)
    assert paths.root == tmp_path
    assert paths.szejo_dir == tmp_path / ".szejo"


def test_find_szejo_paths_missing(tmp_path: Path) -> None:
    with pytest.raises(SzejoDiscoveryError, match="no .szejo/"):
        find_szejo_paths(tmp_path)
