from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "reports",
}


def test_agent_instructions_stay_minimal() -> None:
    agents: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        here = Path(dirpath)
        rel = here.relative_to(ROOT)
        raw_dirs = list(dirnames)
        raw_files = list(filenames)
        assert ".cursorrules" not in raw_files
        assert ".cursorrules" not in raw_dirs
        if rel != Path("."):
            assert "CLAUDE.md" not in raw_files
        if rel == Path(".claude"):
            assert raw_dirs == []
            assert raw_files == ["settings.json"]
        else:
            assert ".claude" not in raw_files
            if rel != Path("."):
                assert ".claude" not in raw_dirs
        dirnames[:] = [name for name in dirnames if name not in SKIP and "egg-info" not in name]
        if here.name == ".cursor":
            assert "skills" not in dirnames
            assert "skills" not in filenames
        for name in filenames:
            if "AGENTS" in name and name.endswith(".md"):
                agents.append(here / name)
    assert agents == [ROOT / "AGENTS.md"]
    text = (ROOT / "AGENTS.md").read_bytes()
    assert len(text) <= 3000
    body = text.decode()
    assert "make check" in body
    assert "make gate" in body
    assert "api/openapi.json" in body
    assert ".szejo/verify/szb" in body
    assert "| Rule | Enforced by |" in body
    assert (ROOT / "CLAUDE.md").read_text() == "@AGENTS.md\n"
