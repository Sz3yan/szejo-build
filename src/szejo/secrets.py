from __future__ import annotations

import json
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
TEST_FIXTURE_AGE_RECIPIENT = "age1p3426gzq2eshpv8z588ylky0uqgdphn4dfv8gxkml7sd7vslfuuskvmyp8"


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


def require_age_key_file() -> Path:
    path = resolve_age_key_file()
    if not path.is_file():
        raise SecretsError(f"age key not found: {path} (run: szejo secrets init)")
    return path


def local_age_recipient() -> str:
    key = require_age_key_file()
    _require_tool("age-keygen")
    result = subprocess.run(
        ["age-keygen", "-y", str(key)],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise SecretsError(result.stderr.strip() or "failed to read public key")
    recipient = result.stdout.strip()
    if not recipient:
        raise SecretsError(f"empty public key from {key}")
    return recipient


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
    print(f"created age key at {path}")
    print(f"public key: {local_age_recipient()}")
    return 0


def _is_sops_name(name: str) -> bool:
    return ".sops." in name


def _is_example_sops(path: Path) -> bool:
    return ".example.sops." in path.name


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


def _age_recipients_in_file(path: Path) -> list[str]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SecretsError(f"cannot read sops metadata from {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise SecretsError(f"expected JSON object in {path}")
    sops_meta = data.get("sops")
    if not isinstance(sops_meta, dict):
        raise SecretsError(f"missing sops metadata in {path}")
    age_entries = sops_meta.get("age") or []
    if not isinstance(age_entries, list):
        raise SecretsError(f"invalid sops.age metadata in {path}")
    recipients: list[str] = []
    for entry in age_entries:
        if isinstance(entry, dict):
            recipient = entry.get("recipient")
            if isinstance(recipient, str) and recipient:
                recipients.append(recipient)
    return recipients


def _fixture_recipient_error(path: Path) -> str:
    return (
        f"{path} is encrypted to the public test fixture age recipient; "
        "re-encrypt with your local age key (szejo secrets init)"
    )


def reject_fixture_recipient(path: Path) -> None:
    if _is_example_sops(path):
        return
    if TEST_FIXTURE_AGE_RECIPIENT in _age_recipients_in_file(path):
        raise SecretsError(_fixture_recipient_error(path))


def edit_secrets(file_arg: str | None) -> int:
    _require_tool("sops")
    paths = find_szejo_paths()
    target = _sops_file_from_args(paths, file_arg)
    recipient = local_age_recipient()
    if _is_example_sops(target):
        if not target.is_file():
            raise SecretsError(f"missing sops file: {target}")
        cmd = ["sops", str(target)]
    else:
        if target.is_file():
            reject_fixture_recipient(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        cmd = ["sops", "--config", os.devnull, "--age", recipient, str(target)]
    result = subprocess.run(cmd, env=_sops_env(), check=False)
    return int(result.returncode)


def _decrypt_sops_text(target: Path) -> str:
    _require_tool("sops")
    if not target.is_file():
        raise SecretsError(f"missing sops file: {target}")
    require_age_key_file()
    if not _is_example_sops(target):
        reject_fixture_recipient(target)
    result = subprocess.run(
        ["sops", "-d", str(target)],
        env=_sops_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise SecretsError(result.stderr.strip() or f"sops decrypt failed: {target}")
    return result.stdout


def load_secret_values(file_arg: str | None = None) -> dict[str, str]:
    paths = find_szejo_paths()
    target = _sops_file_from_args(paths, file_arg)
    plaintext = _decrypt_sops_text(target)
    try:
        data = json.loads(plaintext)
    except json.JSONDecodeError as exc:
        raise SecretsError(f"decrypted secrets are not JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise SecretsError("decrypted secrets must be a JSON object")
    values: dict[str, str] = {}
    for key, value in data.items():
        if key == "sops":
            continue
        if not isinstance(key, str) or not isinstance(value, str):
            raise SecretsError("secret values must be string keys and string values")
        values[key] = value
    return values


def load_secret_env(file_arg: str | None = None) -> dict[str, str]:
    return {key.upper(): value for key, value in load_secret_values(file_arg).items()}


def decrypt_secrets(
    file_arg: str | None,
    *,
    stdout: bool = False,
    output: str | None = None,
) -> int:
    if stdout and output is not None:
        raise SecretsError("use only one of --stdout or --output")
    paths = find_szejo_paths()
    target = _sops_file_from_args(paths, file_arg)
    plaintext = _decrypt_sops_text(target)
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


def _is_allowlisted_szejo_json(rel: str) -> bool:
    path = Path(rel)
    name = path.name
    if name == "environment.json":
        return True
    if rel in (".szejo/config.json", ".szejo/merge-class.json"):
        return True
    if name.endswith(".example.json"):
        return True
    if name.endswith(".schema.json") and "schemas" in path.parts:
        return True
    if _is_sops_name(name):
        return True
    return False


def _local_sops_files(paths: SzejoPaths) -> list[Path]:
    return sorted(p for p in paths.szejo_dir.glob("*.sops.*") if p.is_file())


def check_secrets() -> int:
    _require_tool("sops")
    paths = find_szejo_paths()
    require_age_key_file()

    tracked = _git_ls_files(paths.root, [".szejo"])
    failures: list[str] = []

    for rel in tracked:
        path = Path(rel)
        if path.name == PLAINTEXT_SECRET_NAME:
            failures.append(f"plaintext secret file is tracked by git: {rel}")
            continue
        if path.suffix == ".json" and not _is_allowlisted_szejo_json(rel):
            failures.append(f"plaintext .szejo JSON is tracked by git: {rel}")

    sops_files = [rel for rel in tracked if _is_sops_name(Path(rel).name)]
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

    for target in _local_sops_files(paths):
        if _is_example_sops(target):
            continue
        try:
            reject_fixture_recipient(target)
        except SecretsError as exc:
            failures.append(str(exc))

    if failures:
        for line in failures:
            print(line, file=sys.stderr)
        return 1

    for rel in sops_files:
        print(f"ok: {rel}")
    print("secrets check passed")
    return 0
