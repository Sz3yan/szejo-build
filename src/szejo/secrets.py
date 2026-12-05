from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from shutil import which

from szejo.discovery import SzejoPaths, find_szejo_paths

SZEJO_AGE_KEY_ENV = "SZEJO_AGE_KEY_FILE"
SOPS_AGE_KEY_ENV = "SOPS_AGE_KEY_FILE"
DEFAULT_AGE_KEY_REL = Path(".config") / "sops" / "age" / "keys.txt"
PLAINTEXT_SECRET_NAME = "secrets.json"


class SecretsError(Exception):
    pass


def default_age_key_path() -> Path:
    return Path.home() / DEFAULT_AGE_KEY_REL


def resolve_age_key_file() -> Path:
    override = os.environ.get(SZEJO_AGE_KEY_ENV)
    if override:
        return Path(override).expanduser()
    return default_age_key_path()


def _sops_env() -> dict[str, str]:
    env = os.environ.copy()
    env[SOPS_AGE_KEY_ENV] = str(resolve_age_key_file())
    return env


def _require_tool(name: str) -> None:
    if which(name) is None:
        raise SecretsError(f"required tool not found on PATH: {name}")


def init_age_key() -> int:
    _require_tool("age-keygen")
    path = resolve_age_key_file()
    if path.is_file():
        print(f"age key already present at {path}")
        return 0
    path.parent.mkdir(parents=True, exist_ok=True)
    result = subprocess.run(
        ["age-keygen", "-o", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise SecretsError(result.stderr.strip() or "age-keygen failed")
    path.chmod(0o600)
    pub = subprocess.run(
        ["age-keygen", "-y", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if pub.returncode != 0:
        raise SecretsError(pub.stderr.strip() or "failed to read public key")
    print(f"created age key at {path}")
    print(f"public key: {pub.stdout.strip()}")
    return 0


def _sops_file_from_args(paths: SzejoPaths, file_arg: str | None) -> Path:
    if file_arg:
        candidate = Path(file_arg)
        if not candidate.is_absolute():
            candidate = Path.cwd() / candidate
        return candidate.resolve()
    example = paths.szejo_dir / "secrets.example.sops.json"
    local = paths.szejo_dir / "secrets.sops.json"
    if local.is_file():
        return local.resolve()
    if example.is_file():
        return example.resolve()
    raise SecretsError("no sops file given and no .szejo/secrets.sops.json found")


def edit_secrets(file_arg: str | None) -> int:
    _require_tool("sops")
    paths = find_szejo_paths()
    target = _sops_file_from_args(paths, file_arg)
    if not target.is_file():
        raise SecretsError(f"missing sops file: {target}")
    key = resolve_age_key_file()
    if not key.is_file():
        raise SecretsError(f"age key not found: {key} (run: szejo secrets init)")
    result = subprocess.run(["sops", str(target)], env=_sops_env(), check=False)
    return int(result.returncode)


def decrypt_secrets(
    file_arg: str | None,
    *,
    stdout: bool = False,
    output: str | None = None,
) -> int:
    _require_tool("sops")
    if stdout and output is not None:
        raise SecretsError("use only one of --stdout or --output")
    paths = find_szejo_paths()
    target = _sops_file_from_args(paths, file_arg)
    if not target.is_file():
        raise SecretsError(f"missing sops file: {target}")
    key = resolve_age_key_file()
    if not key.is_file():
        raise SecretsError(f"age key not found: {key} (run: szejo secrets init)")
    result = subprocess.run(
        ["sops", "-d", str(target)],
        env=_sops_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise SecretsError(result.stderr.strip() or f"sops decrypt failed: {target}")
    plaintext = result.stdout
    if stdout:
        sys.stdout.write(plaintext)
        if plaintext and not plaintext.endswith("\n"):
            sys.stdout.write("\n")
        return 0
    if output is not None:
        out_path = Path(output).expanduser()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(plaintext, encoding="utf-8")
        out_path.chmod(0o600)
        print(str(out_path.resolve()))
        return 0
    fd, tmp_name = tempfile.mkstemp(prefix="szejo-secrets-", suffix=".json")
    os.close(fd)
    tmp_path = Path(tmp_name)
    tmp_path.write_text(plaintext, encoding="utf-8")
    tmp_path.chmod(0o600)
    print(str(tmp_path))
    return 0


def _git_ls_files(root: Path, patterns: Sequence[str]) -> list[str]:
    cmd = ["git", "-C", str(root), "ls-files", "-z", "--", *patterns]
    result = subprocess.run(cmd, capture_output=True, check=False)
    if result.returncode != 0:
        err = result.stderr.decode("utf-8", errors="replace").strip()
        raise SecretsError(err or "git ls-files failed")
    if not result.stdout:
        return []
    return [p for p in result.stdout.decode("utf-8").split("\0") if p]


def _is_sops_relpath(rel: str) -> bool:
    name = Path(rel).name
    return ".sops." in name


def _is_allowlisted_szejo_json(rel: str) -> bool:
    name = Path(rel).name
    if name == "environment.json":
        return True
    if name.endswith(".example.json"):
        return True
    if _is_sops_relpath(rel):
        return True
    return False


def check_secrets() -> int:
    _require_tool("sops")
    paths = find_szejo_paths()
    key = resolve_age_key_file()
    if not key.is_file():
        raise SecretsError(f"age key not found: {key} (run: szejo secrets init)")

    tracked = _git_ls_files(paths.root, [".szejo"])
    failures: list[str] = []

    for rel in tracked:
        path = Path(rel)
        if path.name == PLAINTEXT_SECRET_NAME:
            failures.append(f"plaintext secret file is tracked by git: {rel}")
            continue
        if path.suffix == ".json" and not _is_allowlisted_szejo_json(rel):
            failures.append(f"plaintext .szejo JSON is tracked by git: {rel}")

    sops_files = [rel for rel in tracked if _is_sops_relpath(rel)]
    if not sops_files:
        failures.append("no committed .szejo/*.sops.* files found")

    for rel in sops_files:
        target = paths.root / rel
        result = subprocess.run(
            ["sops", "-d", str(target)],
            env=_sops_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            msg = result.stderr.strip() or "decrypt failed"
            failures.append(f"decrypt failed for {rel}: {msg}")

    if failures:
        for line in failures:
            print(line, file=sys.stderr)
        return 1

    for rel in sops_files:
        print(f"ok: {rel}")
    print("secrets check passed")
    return 0
