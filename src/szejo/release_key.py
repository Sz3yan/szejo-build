from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from szejo.discovery import SzejoPaths

KEY_ENV = "SZEJO_RELEASE_KEY"
PUBKEY_ENV = "SZEJO_RELEASE_PUBKEY"
DEFAULT_KEY = Path(".szejo") / "keys" / "release.pem"
CONTEXT = "szejo.release.v1"


class ReleaseKeyError(Exception):
    pass


def key_path(paths: SzejoPaths) -> Path:
    configured = os.environ.get(KEY_ENV)
    return Path(configured) if configured else paths.root / DEFAULT_KEY


def pubkey_path(paths: SzejoPaths) -> Path:
    configured = os.environ.get(PUBKEY_ENV)
    if configured:
        return Path(configured)
    private = key_path(paths)
    return private.with_name(private.name + ".pub")


def key_id(public: Ed25519PublicKey) -> str:
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "rk-" + hashlib.sha256(raw).hexdigest()[:16]


def message(plan_hash: str, image_digest: str | None) -> bytes:
    return f"{CONTEXT}\nplan_hash={plan_hash}\nimage_digest={image_digest or 'none'}".encode()


def generate(paths: SzejoPaths) -> tuple[Path, str]:
    private = key_path(paths)
    if private.exists():
        raise ReleaseKeyError(f"release key already exists: {private}")
    key = Ed25519PrivateKey.generate()
    private.parent.mkdir(parents=True, exist_ok=True)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    descriptor = os.open(private, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(pem)
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    pubkey_path(paths).write_bytes(public)
    return private, key_id(key.public_key())


def load_private(paths: SzejoPaths) -> Ed25519PrivateKey:
    path = key_path(paths)
    if not path.is_file():
        raise ReleaseKeyError(f"no release key at {path}; run szejo release key generate")
    if path.stat().st_mode & 0o077:
        raise ReleaseKeyError(f"release key {path} must be mode 0600")
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    except (ValueError, TypeError) as exc:
        raise ReleaseKeyError(f"release key {path} is not a readable Ed25519 key") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise ReleaseKeyError(f"release key {path} is not Ed25519")
    return key


def load_public(paths: SzejoPaths) -> Ed25519PublicKey:
    path = pubkey_path(paths)
    if not path.is_file():
        raise ReleaseKeyError(f"no release public key at {path}")
    try:
        key = serialization.load_pem_public_key(path.read_bytes())
    except ValueError as exc:
        raise ReleaseKeyError(f"release public key {path} is unreadable") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise ReleaseKeyError(f"release public key {path} is not Ed25519")
    return key


def sign(paths: SzejoPaths, plan_hash: str, image_digest: str | None) -> tuple[str, str]:
    private = load_private(paths)
    signature = private.sign(message(plan_hash, image_digest))
    return base64.urlsafe_b64encode(signature).decode().rstrip("="), key_id(private.public_key())


def verify(paths: SzejoPaths, plan_hash: str, image_digest: str | None, signature: str) -> bool:
    try:
        raw = base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4))
        load_public(paths).verify(raw, message(plan_hash, image_digest))
    except (InvalidSignature, ValueError):
        return False
    return True
