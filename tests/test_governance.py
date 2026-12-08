from __future__ import annotations

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _name(requirement: str) -> str:
    return re.split(r"[<>=!~\[; ]", requirement, maxsplit=1)[0].lower().replace("_", "-")


def test_lockfile_pins_every_declared_dependency_with_hashes():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    declared = list(project["dependencies"]) + list(project["optional-dependencies"]["dev"])
    lock = (ROOT / "requirements.lock").read_text()
    pinned = {m.group(1).lower() for m in re.finditer(r"^([a-z0-9][a-z0-9._-]*)==", lock, re.M)}
    missing = sorted({_name(d) for d in declared} - pinned)
    assert not missing, f"requirements.lock is stale, missing {missing}"
    assert lock.count("--hash=sha256:") >= len(pinned)


def test_gate_runs_the_type_checks():
    makefile = (ROOT / "Makefile").read_text()
    gate = makefile.split("gate-checks:")[1].split("\n\n")[0]
    assert "python3 -m mypy" in gate
    assert "scripts/mypy-ratchet" in gate


def test_lint_rules_that_ban_silent_failure_stay_on():
    ruff = tomllib.loads((ROOT / "pyproject.toml").read_text())["tool"]["ruff"]["lint"]["select"]
    for rule in ("BLE", "S110", "SIM105"):
        assert rule in ruff


def test_nightly_script_parses_and_is_executable():
    import os
    import subprocess

    script = ROOT / "scripts" / "nightly"
    assert os.access(script, os.X_OK)
    assert subprocess.run(["bash", "-n", str(script)]).returncode == 0
