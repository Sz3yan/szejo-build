from __future__ import annotations

import base64
import hashlib
import json
import re
import sys
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

TEST_KID = re.compile(r"^test-[A-Za-z0-9._-]{1,60}$")
SCOPE = re.compile(r"^(bot|build|atlas)(:[a-z0-9_-]+){1,3}$")
AUDIENCES = ("bot", "build", "atlas")
MAX_TTL = 900
PERSON_ONLY = frozenset({"build:approve", "bot:approve"})
DEFAULT_ORG = "00000000-0000-4000-8000-000000000001"
DEFAULT_MACHINE = "machine:00000000-0000-4000-8000-000000000002"


class TestKeyError(Exception):
    pass


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def load_test_key(path: Path) -> dict[str, Any]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        raise TestKeyError(f"{path}: not a JSON test key file") from None
    if not isinstance(raw, dict) or raw.get("test_only") is not True:
        raise TestKeyError(f'{path}: refused, not a test key (needs "test_only": true)')
    kid, issuer, phrase = raw.get("kid"), raw.get("issuer"), raw.get("seed_phrase")
    if not isinstance(kid, str) or not TEST_KID.match(kid):
        raise TestKeyError(f"{path}: refused, a test key's kid starts with 'test-'")
    host = urlsplit(issuer).hostname if isinstance(issuer, str) else None
    if not host or not (host == "example.com" or host.endswith(".example.com")):
        raise TestKeyError(f"{path}: refused, a test key's issuer is on example.com")
    if not isinstance(phrase, str) or "test" not in phrase:
        raise TestKeyError(f"{path}: refused, a test key is derived from a published test phrase")
    return raw


def _signer(key: dict[str, Any]) -> Any:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    seed = hashlib.sha256(key["seed_phrase"].encode("utf-8")).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def test_jwks(key: dict[str, Any]) -> dict[str, Any]:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    raw = _signer(key).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": _b64(raw), "kid": key["kid"]}
    return {"keys": [{**jwk, "alg": "EdDSA", "use": "sig"}]}


def check_scopes(scopes: list[str]) -> list[str]:
    if not scopes:
        raise TestKeyError("give at least one --scope")
    for scope in scopes:
        if not SCOPE.match(scope):
            raise TestKeyError(f"not a contract scope: {scope}")
        if scope in PERSON_ONLY:
            raise TestKeyError(
                f"{scope} is person-only (passkey step-up), never on a machine token"
            )
    return sorted(set(scopes))


def mint_test(
    key: dict[str, Any],
    scopes: list[str],
    *,
    audience: list[str] | None = None,
    ttl: int = 600,
    subject: str = DEFAULT_MACHINE,
    org: str = DEFAULT_ORG,
    key_id: str = "testkey0",
    now: int | None = None,
) -> str:
    if not 1 <= ttl <= MAX_TTL:
        raise TestKeyError(f"--ttl must be 1..{MAX_TTL} seconds")
    if not subject.startswith("machine:"):
        raise TestKeyError("mint-test only makes machine tokens")
    audiences = sorted(set(audience or ["build"]))
    if any(item not in AUDIENCES for item in audiences):
        raise TestKeyError(f"audience must be among {', '.join(AUDIENCES)}")
    issued = int(time.time()) if now is None else now
    claims = {
        "iss": key["issuer"],
        "sub": subject,
        "aud": audiences,
        "org": org,
        "scopes": check_scopes(scopes),
        "jti": str(uuid.uuid4()),
        "iat": issued,
        "nbf": issued,
        "exp": issued + ttl,
        "token_use": "machine",
        "key_id": key_id,
    }
    header = {"alg": "EdDSA", "typ": "at+jwt", "kid": key["kid"]}
    signing_input = ".".join(
        _b64(json.dumps(part, separators=(",", ":")).encode()) for part in (header, claims)
    )
    signature = _signer(key).sign(signing_input.encode("ascii"))
    return f"{signing_input}.{_b64(signature)}"


def cmd_mint_test(
    key_path: str,
    scopes: list[str],
    *,
    audience: list[str] | None,
    ttl: int,
    print_jwks: bool,
) -> int:
    try:
        key = load_test_key(Path(key_path))
        if print_jwks:
            print(json.dumps(test_jwks(key), sort_keys=True))
            return 0
        print(mint_test(key, scopes, audience=audience, ttl=ttl))
    except TestKeyError as exc:
        print(f"mint-test: {exc}", file=sys.stderr)
        return 1
    return 0
