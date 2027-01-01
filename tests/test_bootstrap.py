from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import tarfile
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


ARCHIVE_SUMS = (
    "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
    "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
    "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709",
    "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5",
)
BINARY_SUMS = (
    "88f91962aa2f93ac6ab281d553b9e125f5197bbbce38f9f2437f7299c32e5509",
    "00e91bbe655bd7c47753e8cfe61cb76ea1a5d7e7702fe161ee40102b46b3823b",
    "cee01fea7173f1b779dff188e1c26ecbcb4027d394acc573b23aaf0be260e291",
    "ba52fb1bfabbcde42f032afad3d6e0b19dff8ed105229a16e7caa338bbc0e84f",
)


def fixture_gitleaks_archive(directory: Path) -> tuple[Path, str, str]:
    binary = directory / "gitleaks"
    binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    binary.chmod(0o755)
    archive = directory / "gitleaks.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(binary, arcname="gitleaks")
    return (
        archive,
        hashlib.sha256(archive.read_bytes()).hexdigest(),
        hashlib.sha256(binary.read_bytes()).hexdigest(),
    )


def pin_fixture_gitleaks(gate: Path, archive_sum: str, binary_sum: str) -> None:
    text = gate.read_text(encoding="utf-8")
    for old in ARCHIVE_SUMS:
        assert old in text
        text = text.replace(old, archive_sum)
    for old in BINARY_SUMS:
        assert old in text
        text = text.replace(old, binary_sum)
    gate.write_text(text, encoding="utf-8")


def test_gitleaks_download_installs_verifies_prints_path_and_leaves_path_alone(
    tmp_path: Path,
) -> None:
    gitleaks = Gitleaks(tmp_path)
    (gitleaks.bin / "gitleaks").unlink()
    archive, archive_sum, binary_sum = fixture_gitleaks_archive(tmp_path)
    pin_fixture_gitleaks(gitleaks.gate, archive_sum, binary_sum)
    local = gitleaks.home / ".local" / "bin"
    local.mkdir(parents=True)
    executable(local / "python3", "#!/bin/sh\necho shadowed\nexit 99\n")
    executable(
        gitleaks.bin / "curl",
        "#!/bin/sh\n"
        'out=""\n'
        "while [ $# -gt 0 ]; do\n"
        '  case "$1" in\n'
        "    -o) out=$2; shift 2 ;;\n"
        "    *) shift ;;\n"
        "  esac\n"
        "done\n"
        f'cp "{archive}" "$out"\n',
    )
    path = f"{gitleaks.bin}{os.pathsep}/usr/bin{os.pathsep}/bin"
    done = subprocess.run(
        ["bash", "-c", 'scripts/gate gitleaks; printf "%s\\n" "$PATH"'],
        cwd=gitleaks.repo,
        env=clean_env(PATH=path, HOME=str(gitleaks.home)),
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    lines = done.stdout.strip().splitlines()
    installed = Path(lines[0])
    assert installed.is_absolute()
    assert installed.resolve() == (local / "gitleaks").resolve()
    assert str(local) not in lines[-1]


def test_gitleaks_uses_pinned_venv_binary_without_downloading(tmp_path: Path) -> None:
    gitleaks = Gitleaks(tmp_path)
    (gitleaks.bin / "gitleaks").unlink()
    venv_bin = gitleaks.repo / ".venv" / "bin" / "gitleaks"
    executable(venv_bin, STUB)
    pin_gitleaks(gitleaks.gate, venv_bin)
    result = gitleaks.ensure()
    assert result.returncode == 0, result.stdout + result.stderr
    assert Path(result.stdout.strip().splitlines()[-1]).resolve() == venv_bin.resolve()


def test_ensure_gitleaks_fails_closed_when_called_under_set_plus_e(tmp_path: Path) -> None:
    gitleaks = Gitleaks(tmp_path)
    (gitleaks.bin / "gitleaks").unlink()
    archive, _archive_sum, binary_sum = fixture_gitleaks_archive(tmp_path)
    wrong_archive_sum = "0" * 64
    pin_fixture_gitleaks(gitleaks.gate, wrong_archive_sum, binary_sum)
    executable(
        gitleaks.bin / "curl",
        "#!/bin/sh\n"
        'out=""\n'
        "while [ $# -gt 0 ]; do\n"
        '  case "$1" in\n'
        "    -o) out=$2; shift 2 ;;\n"
        "    *) shift ;;\n"
        "  esac\n"
        "done\n"
        f'cp "{archive}" "$out"\n',
    )
    gate_text = gitleaks.gate.read_text(encoding="utf-8")
    snippet = gate_text.split("\nsha256() {\n")[1].split("\nonly_the_base_gitleaksignore() {\n")[0]
    script = (
        "set +e\n"
        "GITLEAKS_VERSION=8.30.1\n"
        f'root="{gitleaks.repo}"\n'
        f"sha256() {{\n{snippet}\n"
        "ensure_gitleaks\n"
        "exit $?\n"
    )
    path = f"{gitleaks.bin}{os.pathsep}/usr/bin{os.pathsep}/bin"
    done = subprocess.run(
        ["bash", "-c", script],
        cwd=gitleaks.repo,
        env=clean_env(PATH=path, HOME=str(gitleaks.home)),
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode != 0, done.stdout + done.stderr
    assert not (gitleaks.home / ".local" / "bin" / "gitleaks").exists()
