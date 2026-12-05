from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from szejo.compose import COMPOSE_FILENAME, resolve_compose_paths
from szejo.secrets import load_secret_env

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURE_KEY = REPO_ROOT / "tests" / "fixtures" / "age-test-key.txt"
DUMMY_VALUE = "not-a-real-secret"


def _run(
    args: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    return subprocess.run(
        [sys.executable, "-m", "szejo", *args],
        cwd=cwd or REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
        env=merged,
    )


def _fixture_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {"SZEJO_AGE_KEY_FILE": str(FIXTURE_KEY)}
    if extra:
        env.update(extra)
    return env


def _docker_ready() -> bool:
    probe = subprocess.run(
        ["docker", "info"],
        capture_output=True,
        check=False,
    )
    return probe.returncode == 0


def test_resolve_compose_paths() -> None:
    paths = resolve_compose_paths(REPO_ROOT)
    assert paths.root == REPO_ROOT
    assert paths.compose_file == REPO_ROOT / COMPOSE_FILENAME
    assert paths.compose_file.is_file()


def test_load_secret_env_uppercases_keys() -> None:
    previous = os.environ.get("SZEJO_AGE_KEY_FILE")
    os.environ["SZEJO_AGE_KEY_FILE"] = str(FIXTURE_KEY)
    try:
        env = load_secret_env()
    finally:
        if previous is None:
            os.environ.pop("SZEJO_AGE_KEY_FILE", None)
        else:
            os.environ["SZEJO_AGE_KEY_FILE"] = previous
    assert env == {"EXAMPLE_TOKEN": DUMMY_VALUE}


def test_up_fails_closed_on_wrong_key_before_containers(tmp_path: Path) -> None:
    before = subprocess.run(
        ["docker", "ps", "-q", "--filter", "name=szejo-build"],
        capture_output=True,
        text=True,
        check=False,
    )
    wrong_key = tmp_path / "wrong.txt"
    gen = subprocess.run(
        ["age-keygen", "-o", str(wrong_key)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert gen.returncode == 0, gen.stderr
    result = _run(["up"], env={"SZEJO_AGE_KEY_FILE": str(wrong_key)})
    assert result.returncode != 0
    assert "decrypt failed" in result.stderr
    after = subprocess.run(
        ["docker", "ps", "-q", "--filter", "name=szejo-build"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert after.stdout == before.stdout


def test_up_fails_without_szejo(tmp_path: Path) -> None:
    result = _run(["up"], cwd=tmp_path, env=_fixture_env())
    assert result.returncode == 1
    assert "no .szejo/" in result.stderr


@pytest.mark.skipif(not _docker_ready(), reason="docker daemon not available")
def test_up_status_down_idempotent() -> None:
    env = _fixture_env()
    _run(["down"], env=env)

    first = _run(["up"], env=env)
    assert first.returncode == 0, first.stderr + first.stdout

    status = _run(["status"], env=env)
    assert status.returncode == 0, status.stderr
    assert "hello" in status.stdout
    assert "healthy" in status.stdout.lower()

    before = (
        subprocess.run(
            ["docker", "ps", "-q", "--filter", "name=szejo-build"],
            capture_output=True,
            text=True,
            check=True,
        )
        .stdout.strip()
        .splitlines()
    )
    assert before

    second = _run(["up"], env=env)
    assert second.returncode == 0, second.stderr + second.stdout
    after = (
        subprocess.run(
            ["docker", "ps", "-q", "--filter", "name=szejo-build"],
            capture_output=True,
            text=True,
            check=True,
        )
        .stdout.strip()
        .splitlines()
    )
    assert sorted(after) == sorted(before)

    body = subprocess.run(
        [
            "docker",
            "compose",
            "-f",
            str(REPO_ROOT / COMPOSE_FILENAME),
            "exec",
            "-T",
            "hello",
            "wget",
            "-q",
            "-O",
            "-",
            "http://127.0.0.1:8080/",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert body.returncode == 0, body.stderr
    assert "EXAMPLE_TOKEN=set" in body.stdout
    assert DUMMY_VALUE not in body.stdout

    down1 = _run(["down"], env=env)
    assert down1.returncode == 0, down1.stderr
    down2 = _run(["down"], env=env)
    assert down2.returncode == 0, down2.stderr
