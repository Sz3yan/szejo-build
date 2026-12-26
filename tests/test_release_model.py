from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MODEL = ROOT / "models" / "release-promote"
TLA_VERSION = "1.7.4"
TLA_URL = f"https://github.com/tlaplus/tlaplus/releases/download/v{TLA_VERSION}/tla2tools.jar"
TLA_SHA256 = "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
CACHE = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "szejo-build"
JAVA_FIX = "the release model runs in TLC, which needs Java 11 or later on PATH"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fetch(url: str, jar: Path) -> Path:
    if jar.is_file() and digest(jar) == TLA_SHA256:
        return jar
    jar.parent.mkdir(parents=True, exist_ok=True)
    partial = jar.with_name(f"{jar.name}.{os.getpid()}.part")
    with urllib.request.urlopen(url, timeout=120) as response:
        partial.write_bytes(response.read())
    if digest(partial) != TLA_SHA256:
        partial.unlink()
        raise AssertionError(f"{url} did not match its pinned sha256")
    partial.replace(jar)
    return jar


@pytest.fixture(scope="module")
def tla_tools() -> Path:
    return fetch(TLA_URL, CACHE / f"tla2tools-{TLA_VERSION}.jar")


def check(jar: Path, config: str, tmp_path: Path) -> subprocess.CompletedProcess[str]:
    java = shutil.which("java")
    assert java, JAVA_FIX
    return subprocess.run(
        [
            java,
            "-XX:+UseParallelGC",
            "-cp",
            str(jar),
            "tlc2.TLC",
            "-config",
            config,
            "-workers",
            "2",
            "-metadir",
            str(tmp_path / "states"),
            "ReleasePromote.tla",
        ],
        cwd=MODEL,
        capture_output=True,
        text=True,
        timeout=600,
    )


def test_the_approved_release_flow_keeps_every_invariant(tla_tools: Path, tmp_path: Path) -> None:
    done = check(tla_tools, "ReleasePromote.cfg", tmp_path)
    assert done.returncode == 0, done.stdout[-3000:]
    assert "Model checking completed. No error has been found." in done.stdout


def test_without_approval_the_model_finds_an_unapproved_release(
    tla_tools: Path, tmp_path: Path
) -> None:
    done = check(tla_tools, "ReleasePromoteNoApproval.cfg", tmp_path)
    assert done.returncode != 0
    assert "Invariant NoUnapprovedLive is violated." in done.stdout, done.stdout[-3000:]


def test_a_jar_with_another_digest_is_refused(tmp_path: Path) -> None:
    other = tmp_path / "other.jar"
    other.write_bytes(b"not the pinned jar")
    with pytest.raises(AssertionError, match="pinned sha256"):
        fetch(other.as_uri(), tmp_path / "cache" / "tla2tools.jar")
    assert not (tmp_path / "cache" / "tla2tools.jar").exists()
