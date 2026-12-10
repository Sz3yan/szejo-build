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
        dirnames[:] = [name for name in dirnames if name not in SKIP and "egg-info" not in name]
        here = Path(dirpath)
        assert ".claude" not in dirnames
        assert ".claude" not in filenames
        assert ".cursorrules" not in filenames
        assert ".cursorrules" not in dirnames
        assert "CLAUDE.md" not in filenames
        if here.name == ".cursor":
            assert "skills" not in dirnames
            assert "skills" not in filenames
        for name in filenames:
            if "AGENTS" in name and name.endswith(".md"):
                agents.append(here / name)
    assert agents == [ROOT / "AGENTS.md"]
    text = (ROOT / "AGENTS.md").read_bytes()
    assert len(text) <= 600
    body = text.decode()
    assert "make check" in body
    assert "make gate" in body
    assert "api/openapi.json" in body
