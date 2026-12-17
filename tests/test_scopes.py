from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

import mainframe_fixture as mf
from szejo import scopes

REPO_ROOT = Path(__file__).resolve().parents[1]
KEY = REPO_ROOT / "tests" / "fixtures" / "mainframe-test-key.json"


def _run(*args: str, cwd: Path = REPO_ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "szejo", "scopes", "mint-test", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )


def test_cli_token_verifies_with_the_test_verifier() -> None:
    result = _run("--key", str(KEY), "--scope", "build:sandbox", "--scope", "build:doctor")
    assert result.returncode == 0, result.stderr
    identity = mf.verifier().verify(result.stdout.strip())
    assert identity.token_use == "machine"
    assert identity.scopes == frozenset({"build:sandbox", "build:doctor"})
    assert 0 < identity.expires_at - time.time() <= 600


def test_print_jwks_matches_the_fixture() -> None:
    result = _run("--key", str(KEY), "--print-jwks")
    assert json.loads(result.stdout) == mf.jwks()


def _key(tmp_path: Path, **changes: object) -> Path:
    raw = json.loads(KEY.read_text())
    raw.update(changes)
    raw = {key: value for key, value in raw.items() if value is not None}
    path = tmp_path / "key.json"
    path.write_text(json.dumps(raw))
    return path


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"test_only": None}, "not a test key"),
        ({"test_only": "yes"}, "not a test key"),
        ({"kid": "2026-12-a"}, "kid starts with 'test-'"),
        ({"issuer": "https://mainframe.example.org"}, "example.com"),
        ({"issuer": "https://example.com.evil.test"}, "example.com"),
        ({"seed_phrase": "production root"}, "published test phrase"),
    ],
)
def test_refuses_anything_but_a_test_key(
    tmp_path: Path, changes: dict[str, object], reason: str
) -> None:
    result = _run("--key", str(_key(tmp_path, **changes)), "--scope", "build:sandbox")
    assert result.returncode == 1
    assert reason in result.stderr
    assert result.stdout == ""


def test_refuses_a_pem_or_missing_file(tmp_path: Path) -> None:
    pem = tmp_path / "key.pem"
    pem.write_text("not json")
    assert _run("--key", str(pem), "--scope", "build:sandbox").returncode == 1
    assert _run("--key", str(tmp_path / "nope.json"), "--scope", "build:sandbox").returncode == 1


@pytest.mark.parametrize(
    ("args", "reason"),
    [
        (["--scope", "build:approve"], "person-only"),
        (["--scope", "Build:sandbox"], "not a contract scope"),
        ([], "at least one --scope"),
        (["--scope", "build:sandbox", "--ttl", "901"], "1..900"),
        (["--scope", "build:sandbox", "--audience", "evil"], "audience"),
    ],
)
def test_refuses_bad_requests(args: list[str], reason: str) -> None:
    result = _run("--key", str(KEY), *args)
    assert result.returncode == 1
    assert reason in result.stderr


def test_only_machine_tokens() -> None:
    key = scopes.load_test_key(KEY)
    with pytest.raises(scopes.TestKeyError, match="machine"):
        scopes.mint_test(key, ["build:sandbox"], subject=mf.PERSON)


def test_minted_claims_match_the_contract() -> None:
    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource
    from referencing.jsonschema import DRAFT202012

    spec = json.loads((REPO_ROOT / "api" / "openapi.json").read_text())
    registry = Registry().with_resource(
        "urn:api", Resource.from_contents(spec, default_specification=DRAFT202012)
    )
    token = scopes.mint_test(scopes.load_test_key(KEY), ["build:sandbox"])
    header, claims = (
        json.loads(mf.base64.urlsafe_b64decode(p + "==")) for p in token.split(".")[:2]
    )
    for name, value in (("AccessTokenHeader", header), ("AccessTokenClaims", claims)):
        Draft202012Validator(
            {"$ref": f"urn:api#/components/schemas/{name}"}, registry=registry
        ).validate(value)
