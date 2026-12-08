from __future__ import annotations

import base64
import hashlib
import json
import time
import uuid
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from szejo.auth import (
    Identity,
    JwtVerifier,
    StaticKeys,
    StaticRevocations,
    public_key_from_jwk,
    require_scope,
)
from szejo.secrets import load_secret_values
from szejo.vault_ref import Secret, VaultError, VaultRef

FIXTURE = json.loads(
    (Path(__file__).parent / "fixtures" / "mainframe-test-key.json").read_text(encoding="utf-8")
)
KID = FIXTURE["kid"]
ISSUER = FIXTURE["issuer"]
ORG = "6a1f2c3d-0000-4000-8000-000000000001"
MACHINE = "machine:6a1f2c3d-0000-4000-8000-000000000003"
PERSON = "person:6a1f2c3d-0000-4000-8000-000000000004"


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def private_key(phrase: str = FIXTURE["seed_phrase"]) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(phrase.encode()).digest())


def jwk(signer: Ed25519PrivateKey | None = None, kid: str = KID) -> dict[str, str]:
    raw = (signer or private_key()).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "x": b64(raw), "kid": kid, "alg": "EdDSA", "use": "sig"}


def jwks() -> dict[str, Any]:
    return {"keys": [jwk()]}


def claims(**overrides: Any) -> dict[str, Any]:
    now = int(time.time())
    base: dict[str, Any] = {
        "iss": ISSUER,
        "sub": MACHINE,
        "aud": ["build"],
        "org": ORG,
        "scopes": ["build:sandbox"],
        "jti": str(uuid.uuid4()),
        "iat": now,
        "nbf": now,
        "exp": now + 600,
        "token_use": "machine",
        "key_id": "abcd1234",
    }
    base.update(overrides)
    return {key: value for key, value in base.items() if value is not None}


def person_claims(**overrides: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {"sub": PERSON, "token_use": "person", "key_id": None, "sid": "s1"}
    return claims(**{**fields, **overrides})


def mint(
    payload: dict[str, Any] | None = None,
    *,
    header: dict[str, Any] | None = None,
    signer: Ed25519PrivateKey | None = None,
) -> str:
    head = header if header is not None else {"alg": "EdDSA", "typ": "at+jwt", "kid": KID}
    body = payload or claims()
    signing_input = f"{b64(json.dumps(head).encode())}.{b64(json.dumps(body).encode())}"
    signature = (signer or private_key()).sign(signing_input.encode())
    return f"{signing_input}.{b64(signature)}"


def verifier(revoked: set[str] | None = None, clock: Any = time.time) -> JwtVerifier:
    return JwtVerifier(
        issuer=ISSUER,
        audience="build",
        keys=StaticKeys({KID: public_key_from_jwk(jwk())}),
        revocations=StaticRevocations(revoked or set()),
        clock=clock,
    )


class SopsResolver:
    def __init__(self, sops_file: Path, auth: JwtVerifier | None = None) -> None:
        self.sops_file = sops_file
        self.auth = auth or verifier()

    def resolve(self, ref: VaultRef, token: str) -> Secret:
        identity: Identity = self.auth.verify(token)
        try:
            require_scope(identity, ref.read_scope)
        except Exception:
            raise VaultError(403, "forbidden", f"scope does not cover {ref}") from None
        values = load_secret_values(str(self.sops_file))
        if ref.service != "example" or ref.name not in values or ref.version not in (None, 1):
            raise VaultError(404, "not_found", f"no such secret: {ref}")
        return Secret(values[ref.name], VaultRef(ref.service, ref.name, 1))
