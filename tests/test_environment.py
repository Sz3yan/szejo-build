from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]


def load(relative: str) -> dict:
    return json.loads((ROOT / relative).read_text(encoding="utf-8"))


def test_environment_matches_its_schema():
    validator = Draft202012Validator(load(".szejo/schemas/environment.schema.json"))
    environment = load(".szejo/environment.json")
    validator.validate(environment)
    assert not validator.is_valid({**environment, "repositoryDependencies": [""]})


def test_env_check_fails_on_drift_and_sync_repairs_it(tmp_path: Path):
    for name in (".szejo/bin/szejo", ".szejo/environment.json"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / name, tmp_path / name)
    (tmp_path / ".cursor").mkdir()
    cursor = tmp_path / ".cursor" / "environment.json"

    def szejo(action: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(tmp_path / ".szejo" / "bin" / "szejo"), "env", action],
            capture_output=True,
            text=True,
        )

    assert "is missing" in szejo("check").stderr
    assert szejo("sync").returncode == 0
    assert szejo("check").returncode == 0
    cursor.write_text("{}\n", encoding="utf-8")
    drifted = szejo("check")
    assert drifted.returncode == 1
    assert "differs" in drifted.stderr
    assert szejo("sync").returncode == 0
    assert szejo("check").returncode == 0
