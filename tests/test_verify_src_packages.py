from __future__ import annotations

import os
import subprocess

import pytest

from test_gate_probes import MergeRun, commit, git, write

REFUSED = "adds to src/ outside the packages main already has"


def verify(tmp_path, package: str, added: str) -> subprocess.CompletedProcess[str]:
    merge = MergeRun(tmp_path, added)
    git(merge.work, "checkout", "-q", "main")
    write(merge.work, f"src/{package}/__init__.py", "")
    write(merge.work, "scripts/gate-protected", "raise SystemExit(0)\n")
    commit(merge.work, "package")
    git(merge.work, "push", "-q", "origin", "main")
    git(merge.work, "checkout", "-q", "pr")
    world = f'{{"sha": "{merge.sha}", "sha_at_merge": "{merge.sha}", "checks": []}}'
    (merge.state / "world.json").write_text(world)
    dropped = ("MAKE", "MFLAGS", "GIT_", "PYTHON")
    inherited = {k: v for k, v in os.environ.items() if not k.startswith(dropped)}
    stubs = {
        "PATH": f"{merge.bin}{os.pathsep}{os.environ['PATH']}",
        "GH_STUB_STATE": str(merge.state),
    }
    return subprocess.run(
        ["scripts/gate", "verify", "7"],
        cwd=merge.work,
        env=inherited | stubs,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize(
    ("package", "added"),
    [("szejo", "src/szejo/builder.py"), ("szejo_bot", "src/szejo_bot/mainframe/new.py")],
)
def test_a_new_file_inside_a_package_main_has_is_verified(tmp_path, package, added):
    result = verify(tmp_path, package, added)
    assert REFUSED not in result.stderr, result.stderr
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize(
    "added",
    ["src/json.py", "src/requests/__init__.py", "src/Szejo_bot/x.py", "src/szejo_botx/x.py"],
)
def test_a_new_import_name_under_src_waits_for_sy(tmp_path, added):
    result = verify(tmp_path, "szejo_bot", added)
    assert result.returncode == 3, result.stdout + result.stderr
    assert f"{REFUSED}, where Python would import it: {added}" in result.stderr
