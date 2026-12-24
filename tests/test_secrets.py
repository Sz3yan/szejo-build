from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURE_KEY = REPO_ROOT / "tests" / "fixtures" / "age-test-key.txt"
EXAMPLE_SOPS = REPO_ROOT / ".szejo" / "secrets.example.sops.json"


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


def test_help_lists_secrets_group() -> None:
    result = _run(["--help"])
    assert result.returncode == 0
    assert "secrets" in result.stdout


def test_secrets_help_lists_subcommands() -> None:
    result = _run(["secrets", "--help"])
    assert result.returncode == 0
    for name in ("init", "edit", "decrypt", "check"):
        assert name in result.stdout


def test_secrets_requires_subcommand() -> None:
    result = _run(["secrets"])
    assert result.returncode == 1
    assert "usage:" in result.stderr.lower()


def test_init_creates_key_idempotent(tmp_path: Path) -> None:
    key_path = tmp_path / "keys.txt"
    env = {"SZEJO_AGE_KEY_FILE": str(key_path)}
    first = _run(["secrets", "init"], env=env)
    assert first.returncode == 0, first.stderr
    assert key_path.is_file()
    assert "AGE-SECRET-KEY-" not in first.stdout
    assert "AGE-SECRET-KEY-" not in first.stderr
    assert "public key:" in first.stdout
    original = key_path.read_text(encoding="utf-8")
    second = _run(["secrets", "init"], env=env)
    assert second.returncode == 0, second.stderr
    assert "already present" in second.stdout
    assert key_path.read_text(encoding="utf-8") == original
    assert "AGE-SECRET-KEY-" not in second.stdout


def test_check_passes_with_fixture_key() -> None:
    result = _run(["secrets", "check"], env=_fixture_env())
    assert result.returncode == 0, result.stderr
    assert "secrets check passed" in result.stdout
    assert "secrets.example.sops.json" in result.stdout


def test_decrypt_stdout_fixture() -> None:
    result = _run(
        ["secrets", "decrypt", "--stdout", str(EXAMPLE_SOPS)],
        env=_fixture_env(),
    )
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["example_token"] == "not-a-real-secret"


def test_decrypt_default_writes_temp_file() -> None:
    result = _run(
        ["secrets", "decrypt", str(EXAMPLE_SOPS)],
        env=_fixture_env(),
    )
    assert result.returncode == 0, result.stderr
    out = Path(result.stdout.strip())
    assert out.is_file()
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["example_token"] == "not-a-real-secret"
    assert "not-a-real-secret" not in result.stdout
    out.unlink(missing_ok=True)


def test_check_fails_when_secrets_json_tracked(tmp_path: Path) -> None:
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "test"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    szejo = tmp_path / ".szejo"
    szejo.mkdir()
    (szejo / "environment.json").write_text("{}", encoding="utf-8")
    (szejo / "config.json").write_text("{}", encoding="utf-8")
    sops_src = EXAMPLE_SOPS.read_text(encoding="utf-8")
    (szejo / "secrets.example.sops.json").write_text(sops_src, encoding="utf-8")
    (szejo / "secrets.json").write_text(
        '{"example_token": "not-a-real-secret"}',
        encoding="utf-8",
    )
    subprocess.run(
        [
            "git",
            "add",
            "-f",
            ".szejo/config.json",
            ".szejo/environment.json",
            ".szejo/secrets.example.sops.json",
        ],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "add", "-f", ".szejo/secrets.json"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "commit", "-m", "fixture"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    result = _run(["secrets", "check"], cwd=tmp_path, env=_fixture_env())
    assert result.returncode == 1
    assert "plaintext secret file is tracked" in result.stderr
    assert ".szejo/config.json" not in result.stderr
    assert ".szejo/environment.json" not in result.stderr


def test_check_fails_when_decrypt_impossible(tmp_path: Path) -> None:
    wrong_key = tmp_path / "wrong.txt"
    gen = subprocess.run(
        ["age-keygen", "-o", str(wrong_key)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert gen.returncode == 0, gen.stderr
    result = _run(
        ["secrets", "check"],
        env={"SZEJO_AGE_KEY_FILE": str(wrong_key)},
    )
    assert result.returncode == 1
    assert "decrypt failed" in result.stderr


def test_check_fails_when_real_file_uses_fixture_recipient(tmp_path: Path) -> None:
    local_key = tmp_path / "local.txt"
    gen = subprocess.run(
        ["age-keygen", "-o", str(local_key)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert gen.returncode == 0, gen.stderr
    real = REPO_ROOT / ".szejo" / "secrets.sops.json"
    real.write_text(EXAMPLE_SOPS.read_text(encoding="utf-8"), encoding="utf-8")
    try:
        check = _run(["secrets", "check"], env=_fixture_env())
        assert check.returncode == 1
        assert "test fixture age recipient" in check.stderr
        edit = _run(
            ["secrets", "edit", str(real)],
            env={"SZEJO_AGE_KEY_FILE": str(local_key)},
        )
        assert edit.returncode == 1
        assert "test fixture age recipient" in edit.stderr
    finally:
        real.unlink(missing_ok=True)


def test_edit_encrypts_real_file_to_local_recipient(tmp_path: Path) -> None:
    local_key = tmp_path / "local.txt"
    gen = subprocess.run(
        ["age-keygen", "-o", str(local_key)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert gen.returncode == 0, gen.stderr
    pub = subprocess.run(
        ["age-keygen", "-y", str(local_key)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    assert pub.startswith("age1")
    assert pub != "age1p3426gzq2eshpv8z588ylky0uqgdphn4dfv8gxkml7sd7vslfuuskvmyp8"

    real = REPO_ROOT / ".szejo" / "secrets.sops.json"
    plain = tmp_path / "plain.json"
    plain.write_text('{"example_token": "not-a-real-secret"}\n', encoding="utf-8")
    editor = tmp_path / "editor.sh"
    editor.write_text(f"#!/bin/sh\ncp '{plain}' \"$1\"\n", encoding="utf-8")
    editor.chmod(0o755)
    real.unlink(missing_ok=True)
    try:
        result = _run(
            ["secrets", "edit", str(real)],
            env={
                "SZEJO_AGE_KEY_FILE": str(local_key),
                "EDITOR": str(editor),
                "SOPS_EDITOR": str(editor),
            },
        )
        assert result.returncode == 0, result.stderr
        assert real.is_file()
        data = json.loads(real.read_text(encoding="utf-8"))
        recipients = [entry["recipient"] for entry in data["sops"]["age"]]
        assert recipients == [pub]
        assert "age1p3426gzq2eshpv8z588ylky0uqgdphn4dfv8gxkml7sd7vslfuuskvmyp8" not in recipients
        check = _run(["secrets", "check"], env=_fixture_env())
        assert check.returncode == 0, check.stderr
    finally:
        real.unlink(missing_ok=True)


@pytest.mark.skipif(not FIXTURE_KEY.is_file(), reason="fixture key missing")
def test_fixture_key_is_labelled() -> None:
    text = FIXTURE_KEY.read_text(encoding="utf-8")
    assert "TEST FIXTURE ONLY" in text
    assert "AGE-SECRET-KEY-" in text
