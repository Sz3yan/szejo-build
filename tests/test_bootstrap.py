from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from test_gate_probes import pin_gitleaks, write
from test_verify_pr import clean_env

ROOT = Path(__file__).resolve().parents[1]
STUB = "#!/bin/sh\nexit 0\n"
UNBUILDABLE = "nothing==1.0 --hash=sha256:" + "0" * 64 + "\n"


def executable(path: Path, text: str) -> None:
    write(path.parent, path.name, text)
    path.chmod(0o755)


class Rebuild:
    def __init__(self, root: Path) -> None:
        self.tree = root / "tree"
        self.venv = self.tree / ".venv"
        self.bin = root / "bin"
        self.bin.mkdir()
        write(self.tree, "pyproject.toml", '[project]\nname = "szejo"\nversion = "0"\n')
        write(self.tree, "requirements.lock", "# no dependencies\n")
        self.script = self.tree / "scripts" / "verify-bootstrap"
        executable(self.script, (ROOT / "scripts" / "verify-bootstrap").read_text())
        self.gitleaks = self.venv / "bin" / "gitleaks"
        executable(self.gitleaks, STUB)
        write(self.venv, "keep", "old\n")

    def run(self, **env: str) -> subprocess.CompletedProcess[str]:
        path = f"{self.bin}{os.pathsep}{os.environ['PATH']}"
        return subprocess.run(
            [str(self.script), str(self.venv)],
            cwd=self.tree,
            env=clean_env(PATH=path, **env),
            capture_output=True,
            text=True,
        )


def test_the_pinned_gitleaks_survives_a_rebuild(tmp_path):
    rebuild = Rebuild(tmp_path)
    pin_gitleaks(rebuild.script, rebuild.gitleaks)
    result = rebuild.run()
    assert result.returncode == 0, result.stderr
    assert not (rebuild.venv / "keep").exists()
    assert rebuild.gitleaks.read_text() == STUB


def test_an_unpinned_gitleaks_does_not_survive_a_rebuild(tmp_path):
    rebuild = Rebuild(tmp_path)
    result = rebuild.run()
    assert result.returncode == 0, result.stderr
    assert not rebuild.gitleaks.exists()


def test_a_failure_while_saving_leaves_the_venv_alone(tmp_path):
    rebuild = Rebuild(tmp_path)
    pin_gitleaks(rebuild.script, rebuild.gitleaks)
    executable(rebuild.bin / "mktemp", "#!/bin/sh\nexit 1\n")
    assert rebuild.run().returncode != 0
    assert (rebuild.venv / "keep").exists()
    assert rebuild.gitleaks.exists()


def test_a_failed_rebuild_leaves_no_partial_venv(tmp_path):
    rebuild = Rebuild(tmp_path)
    write(rebuild.tree, "requirements.lock", UNBUILDABLE)
    assert rebuild.run(PIP_NO_INDEX="1").returncode != 0
    assert not rebuild.venv.exists()


class Gitleaks:
    def __init__(self, root: Path) -> None:
        self.repo = root / "repo"
        self.home = root / "home"
        self.bin = root / "bin"
        self.repo.mkdir()
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True, env=clean_env())
        subprocess.run(
            ["git", "-C", str(self.repo), "remote", "add", "origin", "."],
            check=True,
            env=clean_env(),
        )
        self.gate = self.repo / "scripts" / "gate"
        executable(self.gate, (ROOT / "scripts" / "gate").read_text())
        executable(self.bin / "gh", "#!/bin/sh\nexit 1\n")
        executable(self.bin / "curl", "#!/bin/sh\nexit 22\n")
        executable(self.bin / "gitleaks", "#!/bin/sh\necho 8.30.1\n")

    def ensure(self) -> subprocess.CompletedProcess[str]:
        path = f"{self.bin}{os.pathsep}{os.environ['PATH']}"
        return subprocess.run(
            [str(self.gate), "gitleaks"],
            cwd=self.repo,
            env=clean_env(PATH=path, HOME=str(self.home)),
            capture_output=True,
            text=True,
        )


def test_a_gitleaks_that_only_claims_the_version_is_not_trusted(tmp_path):
    gitleaks = Gitleaks(tmp_path)
    executable(gitleaks.home / ".local" / "bin" / "gitleaks", STUB)
    result = gitleaks.ensure()
    assert result.returncode == 22, result.stdout + result.stderr


def test_a_gitleaks_with_the_pinned_checksum_is_used_without_a_download(tmp_path):
    gitleaks = Gitleaks(tmp_path)
    pin_gitleaks(gitleaks.gate, gitleaks.bin / "gitleaks")
    result = gitleaks.ensure()
    assert result.returncode == 0, result.stdout + result.stderr


ARCHES = {
    "Linux-x86_64|Linux-amd64",
    "Linux-aarch64|Linux-arm64",
    "Darwin-x86_64",
    "Darwin-arm64",
}


def gitleaks_pins(script: str, before_digest: str) -> tuple[list[str], dict[str, str]]:
    text = (ROOT / "scripts" / script).read_text()
    versions = re.findall(r"^GITLEAKS_VERSION=(\S+)$", text, flags=re.MULTILINE)
    body = text.split("\npinned_gitleaks() {\n")[1].split("\n}\n")[0]
    row = rf"^ *(\S+)\) {before_digest}([0-9a-f]{{64}})\b"
    return versions, dict(re.findall(row, body, flags=re.MULTILINE))


def test_the_gate_and_the_bootstrap_pin_the_same_gitleaks():
    gate_versions, gate_digests = gitleaks_pins("gate", r'\[ "\$sum" = ')
    boot_versions, boot_digests = gitleaks_pins("verify-bootstrap", "echo ")
    assert gate_versions == boot_versions == ["8.30.1"]
    assert set(gate_digests) == ARCHES
    assert gate_digests == boot_digests


class NoSha256sum:
    TOOLS = (
        "bash",
        "sh",
        "dirname",
        "id",
        "uname",
        "cat",
        "cut",
        "grep",
        "rm",
        "mktemp",
        "install",
    )

    def __init__(self, root: Path) -> None:
        self.repo = root / "repo"
        self.home = root / "home"
        self.bin = root / "bin"
        self.calls = root / "shasum.log"
        self.home.mkdir()
        self.bin.mkdir()
        for name in self.TOOLS:
            (self.bin / name).symlink_to(shutil.which(name) or name)
        executable(
            self.bin / "shasum",
            f'#!/bin/sh\necho "$@" >> "{self.calls}"\n'
            '[ "$1 $2" = "-a 256" ] && shift 2\n'
            f'exec "{shutil.which("sha256sum")}" "$@"\n',
        )
        for name in ("sops", "age", "java", "docker"):
            executable(self.bin / name, STUB)
        write(self.repo, "scripts/cloud-setup", (ROOT / "scripts" / "cloud-setup").read_text())
        write(self.repo, "scripts/verify-bootstrap", "")
        executable(self.repo / "scripts" / "verify-bootstrap", "#!/bin/sh\ntouch rebuilt\n")
        write(self.repo, ".cursor/start.sh", "exit 0\n")
        write(self.repo, "requirements.lock", "a\n")
        write(self.repo, "pyproject.toml", "b\n")

    def lock(self) -> str:
        lines = "".join(
            f"{hashlib.sha256(text).hexdigest()}  {name}\n"
            for name, text in (("requirements.lock", b"a\n"), ("pyproject.toml", b"b\n"))
        )
        return hashlib.sha256(lines.encode()).hexdigest()[:16]

    def run(self) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", "scripts/cloud-setup"],
            cwd=self.repo,
            env={"PATH": str(self.bin), "HOME": str(self.home)},
            capture_output=True,
            text=True,
        )


def test_cloud_setup_hashes_with_shasum_when_sha256sum_is_missing(tmp_path):
    setup = NoSha256sum(tmp_path)
    write(setup.repo, ".venv/.cloud-setup", setup.lock() + "\n")
    result = setup.run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert not (setup.repo / "rebuilt").exists()
    assert "-a 256 requirements.lock pyproject.toml" in setup.calls.read_text()


@pytest.mark.parametrize("name", ["sops", "age"])
def test_cloud_setup_checks_downloads_with_shasum(tmp_path, name):
    setup = NoSha256sum(tmp_path)
    (setup.bin / name).unlink()
    executable(setup.bin / "curl", '#!/bin/sh\nshift 2\necho tampered > "$1"\n')
    result = setup.run()
    assert result.returncode != 0
    assert "-a 256 -c -" in setup.calls.read_text()
    assert "did NOT match" in result.stderr
