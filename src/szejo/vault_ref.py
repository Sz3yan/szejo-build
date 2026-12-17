from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from szejo.auth import LOOPBACK, MAX_BODY, BotConfig

REF = re.compile(r"^vault://([a-z0-9][a-z0-9-]*)/([a-z0-9][a-z0-9._-]*)(?:#v([0-9]+))?$")


class VaultRefError(ValueError):
    pass


class VaultError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code


@dataclass(frozen=True)
class VaultRef:
    service: str
    name: str
    version: int | None = None

    def __str__(self) -> str:
        suffix = "" if self.version is None else f"#v{self.version}"
        return f"vault://{self.service}/{self.name}{suffix}"

    @property
    def read_scope(self) -> str:
        return f"bot:vault:read:{self.service}"


def parse_ref(text: Any) -> VaultRef:
    if not isinstance(text, str):
        raise VaultRefError("not a vault:// reference")
    match = REF.fullmatch(text)
    if not match:
        raise VaultRefError("not a vault://service/name#vN reference")
    service, name, version = match.groups()
    number = None if version is None else int(version)
    if number is not None and number < 1:
        raise VaultRefError("vault reference versions start at v1")
    return VaultRef(service=service, name=name, version=number)


def is_ref(text: Any) -> bool:
    try:
        parse_ref(text)
    except VaultRefError:
        return False
    return True


class Secret:
    __slots__ = ("_value", "ref")

    def __init__(self, value: str, ref: VaultRef) -> None:
        self._value = value
        self.ref = ref

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return f"Secret({self.ref}, [redacted])"

    __str__ = __repr__

    def __reduce__(self) -> Any:
        raise TypeError("secrets cannot be pickled")

    def __format__(self, spec: str) -> str:
        return repr(self)


class Resolver(Protocol):
    def resolve(self, ref: VaultRef, token: str) -> Secret: ...


Post = Callable[[str, dict[str, Any], str], tuple[int, Any]]

ERRORS = {
    401: ("unauthenticated", "Vault refused the token"),
    403: ("forbidden", "the token's scope does not cover this service"),
    404: ("not_found", "no such secret or version"),
    422: ("invalid_ref", "Vault rejected the reference"),
}


def http_post_json(timeout: float) -> Post:
    def post(url: str, body: dict[str, Any], token: str) -> tuple[int, Any]:
        if not (url.startswith("https://") or LOOPBACK.match(url)):
            raise VaultError(503, "vault_unreachable", "Vault URL must be https or loopback http")
        request = urllib.request.Request(
            url,
            data=json.dumps(body).encode(),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Authorization": f"Bearer {token}",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                status, raw = response.status, response.read(MAX_BODY + 1)
        except urllib.error.HTTPError as exc:
            return exc.code, None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise VaultError(503, "vault_unreachable", "could not reach Vault") from None
        if len(raw) > MAX_BODY:
            raise VaultError(502, "vault_bad_response", "Vault response too large")
        try:
            return status, json.loads(raw)
        except json.JSONDecodeError:
            raise VaultError(502, "vault_bad_response", "Vault sent invalid JSON") from None

    return post


class VaultResolver:
    def __init__(self, config: BotConfig, post: Post | None = None) -> None:
        self.url = f"{config.url}/v1/bot/vault/read"
        self.post = post or http_post_json(config.timeout_seconds)

    def resolve(self, ref: VaultRef, token: str) -> Secret:
        status, body = self.post(self.url, {"ref": str(ref)}, token)
        if status in ERRORS:
            code, message = ERRORS[status]
            raise VaultError(status, code, f"{message}: {ref}")
        if status != 200 or not isinstance(body, dict):
            raise VaultError(502, "vault_bad_response", f"unexpected Vault answer for {ref}")
        value = body.get("value")
        try:
            pinned = parse_ref(body.get("ref"))
        except VaultRefError:
            raise VaultError(502, "vault_bad_response", f"Vault answered without a ref for {ref}")
        if not isinstance(value, str) or (pinned.service, pinned.name) != (ref.service, ref.name):
            raise VaultError(502, "vault_bad_response", f"Vault answered for another secret: {ref}")
        if pinned.version is None or (ref.version is not None and pinned.version != ref.version):
            raise VaultError(502, "vault_bad_response", f"Vault answered another version: {ref}")
        return Secret(value, pinned)


def resolve_all(refs: dict[str, VaultRef], resolver: Resolver, token: str) -> dict[str, Secret]:
    return {name: resolver.resolve(ref, token) for name, ref in sorted(refs.items())}
