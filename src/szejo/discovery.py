from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SZEJO_DIR_NAME = ".szejo"
EXAMPLE_SUFFIX = ".example.json"


class SzejoDiscoveryError(Exception):
    pass


@dataclass(frozen=True)
class SzejoPaths:
    root: Path
    szejo_dir: Path

    def example_path(self, name: str) -> Path:
        return self.szejo_dir / f"{name}{EXAMPLE_SUFFIX}"

    def config_path(self, name: str) -> Path:
        return self.szejo_dir / f"{name}.json"

    def read_json(self, path: Path) -> dict[str, Any]:
        if not path.is_file():
            raise SzejoDiscoveryError(f"missing config: {path}")
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise SzejoDiscoveryError(f"expected JSON object in {path}")
        return data

    def read_config(self, name: str) -> dict[str, Any]:
        return self.read_json(self.config_path(name))

    def read_example(self, name: str) -> dict[str, Any]:
        return self.read_json(self.example_path(name))


def find_szejo_paths(start: Path | None = None) -> SzejoPaths:
    current = (start or Path.cwd()).resolve()
    for candidate in (current, *current.parents):
        szejo_dir = candidate / SZEJO_DIR_NAME
        if szejo_dir.is_dir():
            return SzejoPaths(root=candidate, szejo_dir=szejo_dir)
    raise SzejoDiscoveryError(f"no {SZEJO_DIR_NAME}/ directory found from {current} upward")
