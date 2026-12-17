from __future__ import annotations

import base64
import binascii
import json
import re
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal, Protocol

from szejo.discovery import SzejoPaths
from szejo.schemautil import validate_instance

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

TokenUse = Literal["machine", "person"]
MAX_LIFETIME = 900
APPROVE_SCOPE = "build:approve"
APPROVE_LIFETIME = 300
STEP_UP_WINDOW = 300
LEEWAY = 30
MAX_BODY = 1 << 20
SUBJECT = re.compile(
    r"^(machine|person):[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
SCOPE = re.compile(r"^(bot|build|atlas)(:[a-z0-9_-]+){1,3}$")
B64URL = re.compile(r"^[A-Za-z0-9_-]*$")
LOOPBACK = re.compile(r"^http://(127\.0\.0\.1|localhost)(:[0-9]+)?(/|$)")
REQUIRED_CLAIMS = ("iss", "sub", "aud", "org", "scopes", "jti", "iat", "nbf", "exp", "token_use")
ALLOWED_CLAIMS = frozenset(REQUIRED_CLAIMS) | {"key_id", "sid", "step_up_at", "agent"}
NON_DELEGABLE = frozenset({"build:approve", "bot:approve", "bot:admin"})
AGENT_LIFETIME = 300


class AuthError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code


def unauthenticated(message: str, code: str = "invalid_token") -> AuthError:
    return AuthError(401, code, message)


def forbidden(message: str, code: str = "insufficient_scope") -> AuthError:
    return AuthError(403, code, message)


@dataclass(frozen=True)
class Identity:
    subject: str
    org: str
    scopes: frozenset[str]
    token_use: TokenUse
    jti: str
    expires_at: int
    step_up_at: int | None = None
    agent: str | None = None

    def has(self, scope: str) -> bool:
        return scope in self.scopes


class Verifier(Protocol):
    def verify(self, token: str) -> Identity: ...


def require_scope(identity: Identity, scope: str, token_use: str = "any") -> None:
    if token_use not in ("any", identity.token_use):
        raise forbidden(f"this route needs a {token_use} token", "wrong_token_use")
    if not identity.has(scope):
        raise forbidden(f"missing scope {scope}")


def bearer_token(headers: Mapping[str, str]) -> str:
    value = None
    for name, item in headers.items():
        if name.lower() == "authorization":
            value = item
            break
    if not value:
        raise unauthenticated("missing bearer token", "missing_token")
    scheme, _, token = value.strip().partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token or " " in token:
        raise unauthenticated("authorization must be 'Bearer <token>'", "missing_token")
    return token


def authenticate(
    headers: Mapping[str, str], verifier: Verifier, scope: str, token_use: str = "any"
) -> Identity:
    identity = verifier.verify(bearer_token(headers))
    require_scope(identity, scope, token_use)
    return identity


def _b64decode(part: str) -> bytes:
    if not B64URL.match(part):
        raise unauthenticated("token is not compact JWS")
    try:
        return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
    except (binascii.Error, ValueError) as exc:
        raise unauthenticated("token is not compact JWS") from exc


def _json_part(part: str) -> dict[str, Any]:
    try:
        value = json.loads(_b64decode(part))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise unauthenticated("token is not compact JWS") from exc
    if not isinstance(value, dict):
        raise unauthenticated("token is not compact JWS")
    return value


def public_key_from_jwk(jwk: Mapping[str, Any]) -> Ed25519PublicKey:
    if set(jwk) - {"kty", "crv", "x", "kid", "alg", "use"}:
        raise ValueError("jwk has members a public Ed25519 key never carries")
    if (
        jwk.get("kty") != "OKP"
        or jwk.get("crv") != "Ed25519"
        or jwk.get("alg") != "EdDSA"
        or jwk.get("use") != "sig"
    ):
        raise ValueError("jwk is not a public Ed25519 signing key")
    x = jwk.get("x")
    if not isinstance(x, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", x):
        raise ValueError("jwk x is invalid")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    return Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(x + "="))


def parse_jwks(document: Any) -> dict[str, Ed25519PublicKey]:
    if not isinstance(document, dict) or not isinstance(document.get("keys"), list):
        raise ValueError("jwks must be an object with a keys list")
    keys: dict[str, Ed25519PublicKey] = {}
    for jwk in document["keys"]:
        if not isinstance(jwk, dict) or not isinstance(jwk.get("kid"), str) or not jwk["kid"]:
            raise ValueError("jwks key needs a kid")
        keys[jwk["kid"]] = public_key_from_jwk(jwk)
    if not keys:
        raise ValueError("jwks has no keys")
    return keys


class KeySource(Protocol):
    def get(self, kid: str) -> Ed25519PublicKey | None: ...


class RevocationSource(Protocol):
    def is_revoked(self, jti: str) -> bool: ...


@dataclass
class StaticKeys:
    keys: dict[str, Ed25519PublicKey]

    def get(self, kid: str) -> Ed25519PublicKey | None:
        return self.keys.get(kid)


@dataclass
class StaticRevocations:
    revoked: set[str] = field(default_factory=set)

    def is_revoked(self, jti: str) -> bool:
        return jti in self.revoked


Fetch = Callable[[str], Any]


def http_get_json(timeout: float) -> Fetch:
    def fetch(url: str) -> Any:
        if not (url.startswith("https://") or LOOPBACK.match(url)):
            raise AuthError(503, "bot_unreachable", "szejo-bot URL must be https or loopback http")
        request = urllib.request.Request(url, headers={"Accept": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                body = response.read(MAX_BODY + 1)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise AuthError(503, "bot_unreachable", "could not reach Mainframe") from exc
        if len(body) > MAX_BODY:
            raise AuthError(503, "bot_unreachable", "Mainframe response too large")
        try:
            return json.loads(body)
        except json.JSONDecodeError as exc:
            raise AuthError(503, "bot_unreachable", "Mainframe sent invalid JSON") from exc

    return fetch


class HttpJwks:
    def __init__(
        self, url: str, fetch: Fetch, ttl: float, clock: Callable[[], float] = time.time
    ) -> None:
        self.url = url
        self.fetch = fetch
        self.ttl = ttl
        self.clock = clock
        self._keys: dict[str, Ed25519PublicKey] = {}
        self._fetched_at: float | None = None
        self._lock = threading.Lock()

    def _refresh(self) -> None:
        try:
            keys = parse_jwks(self.fetch(self.url))
        except ValueError as exc:
            raise AuthError(503, "bot_unreachable", "Mainframe JWKS is invalid") from exc
        self._keys = keys
        self._fetched_at = self.clock()

    def get(self, kid: str) -> Ed25519PublicKey | None:
        with self._lock:
            stale = self._fetched_at is None or self.clock() - self._fetched_at >= self.ttl
            if stale or kid not in self._keys:
                recent = self._fetched_at is not None and self.clock() - self._fetched_at < 1
                if stale or not recent:
                    self._refresh()
            return self._keys.get(kid)


class HttpRevocations:
    def __init__(
        self, url: str, fetch: Fetch, ttl: float, clock: Callable[[], float] = time.time
    ) -> None:
        self.url = url
        self.fetch = fetch
        self.ttl = ttl
        self.clock = clock
        self._revoked: frozenset[str] = frozenset()
        self._fetched_at: float | None = None
        self._lock = threading.Lock()

    def is_revoked(self, jti: str) -> bool:
        with self._lock:
            if self._fetched_at is None or self.clock() - self._fetched_at >= self.ttl:
                document = self.fetch(self.url)
                revoked = document.get("revoked") if isinstance(document, dict) else None
                if not isinstance(revoked, list):
                    raise AuthError(503, "bot_unreachable", "Mainframe revocations are invalid")
                self._revoked = frozenset(
                    item["jti"] for item in revoked if isinstance(item, dict) and "jti" in item
                )
                self._fetched_at = self.clock()
            return jti in self._revoked


class JwtVerifier:
    def __init__(
        self,
        *,
        issuer: str,
        audience: str,
        keys: KeySource,
        revocations: RevocationSource,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.issuer = issuer
        self.audience = audience
        self.keys = keys
        self.revocations = revocations
        self.clock = clock

    def verify(self, token: str) -> Identity:
        if not isinstance(token, str) or token.count(".") != 2 or len(token) > 8192:
            raise unauthenticated("token is not compact JWS")
        header_part, claims_part, signature_part = token.split(".")
        header = _json_part(header_part)
        if set(header) != {"alg", "typ", "kid"}:
            raise unauthenticated("token header must be exactly alg, typ, kid")
        if header["alg"] != "EdDSA":
            raise unauthenticated("token alg must be EdDSA")
        if header["typ"] != "at+jwt":
            raise unauthenticated("token typ must be at+jwt")
        if not isinstance(header["kid"], str) or not header["kid"]:
            raise unauthenticated("token kid is missing")
        key = self.keys.get(header["kid"])
        if key is None:
            raise unauthenticated("token kid is not in the Mainframe JWKS")
        from cryptography.exceptions import InvalidSignature

        try:
            key.verify(_b64decode(signature_part), f"{header_part}.{claims_part}".encode())
        except InvalidSignature as exc:
            raise unauthenticated("token signature does not verify") from exc
        claims = _json_part(claims_part)
        identity = self._check_claims(claims)
        if self.revocations.is_revoked(identity.jti):
            raise unauthenticated("token is revoked", "revoked_token")
        return identity

    def _check_claims(self, claims: dict[str, Any]) -> Identity:
        missing = [name for name in REQUIRED_CLAIMS if name not in claims]
        if missing:
            raise unauthenticated(f"token is missing claims: {', '.join(missing)}")
        if set(claims) - ALLOWED_CLAIMS:
            raise unauthenticated("token has claims outside the contract")
        if claims["iss"] != self.issuer:
            raise unauthenticated("token issuer is not this Mainframe")
        audience = claims["aud"]
        if not isinstance(audience, list) or self.audience not in audience:
            raise unauthenticated(f"token audience does not include {self.audience}")
        times = {name: claims.get(name) for name in ("iat", "nbf", "exp")}
        if not all(
            isinstance(value, int) and not isinstance(value, bool) for value in times.values()
        ):
            raise unauthenticated("token times must be integers")
        now = int(self.clock())
        if claims["nbf"] > now + LEEWAY:
            raise unauthenticated("token is not valid yet", "expired_token")
        if now >= claims["exp"]:
            raise unauthenticated("token has expired", "expired_token")
        if claims["exp"] - claims["iat"] > MAX_LIFETIME:
            raise unauthenticated("token lifetime is longer than the contract allows")
        token_use = claims["token_use"]
        subject = claims["sub"]
        if token_use not in ("machine", "person"):
            raise unauthenticated("token_use must be machine or person")
        if not isinstance(subject, str) or not SUBJECT.match(subject):
            raise unauthenticated("token subject is invalid")
        if not subject.startswith(f"{token_use}:"):
            raise unauthenticated("token subject does not match token_use")
        if token_use == "machine" and ("key_id" not in claims or "sid" in claims):
            raise unauthenticated("machine tokens carry key_id and no sid")
        if token_use == "machine" and "step_up_at" in claims:
            raise unauthenticated("machine tokens never carry step_up_at")
        if token_use == "person" and ("sid" not in claims or "key_id" in claims):
            raise unauthenticated("person tokens carry sid and no key_id")
        scopes = claims["scopes"]
        if not isinstance(scopes, list) or not all(
            isinstance(s, str) and SCOPE.match(s) for s in scopes
        ):
            raise unauthenticated("token scopes are invalid")
        if not isinstance(claims["org"], str) or not isinstance(claims["jti"], str):
            raise unauthenticated("token org and jti must be strings")
        agent = claims.get("agent")
        if agent is not None:
            if not isinstance(agent, str) or token_use != "machine":
                raise unauthenticated("the agent claim is only on machine tokens")
            if claims["exp"] - claims["iat"] > AGENT_LIFETIME:
                raise unauthenticated("a delegated credential lives at most 300 seconds")
            if NON_DELEGABLE & set(scopes):
                raise unauthenticated("a delegated credential never carries this scope")
        step_up_at = claims.get("step_up_at")
        if APPROVE_SCOPE in scopes:
            if token_use != "person" or not isinstance(step_up_at, int):
                raise unauthenticated("build:approve needs a person token from a passkey step-up")
            if claims["exp"] - claims["iat"] > APPROVE_LIFETIME:
                raise unauthenticated("a build:approve token lives at most 300 seconds")
            if claims["iat"] - step_up_at > STEP_UP_WINDOW or step_up_at > claims["iat"] + LEEWAY:
                raise unauthenticated("the step-up behind this build:approve token is too old")
        return Identity(
            subject=subject,
            org=claims["org"],
            scopes=frozenset(scopes),
            token_use=token_use,
            jti=claims["jti"],
            expires_at=claims["exp"],
            step_up_at=step_up_at if isinstance(step_up_at, int) else None,
            agent=agent,
        )


@dataclass(frozen=True)
class BotConfig:
    url: str
    issuer: str
    audience: str = "build"
    jwks_cache_seconds: int = 300
    revocations_cache_seconds: int = 30
    timeout_seconds: float = 5.0


def load_bot_config(paths: SzejoPaths) -> BotConfig:
    path = paths.config_path("bot")
    if not path.is_file():
        raise AuthError(503, "bot_not_configured", f"missing {path} (see .szejo/bot.example.json)")
    raw = json.loads(path.read_text(encoding="utf-8"))
    errors = validate_instance(raw, "bot.schema.json", paths=paths)
    if errors:
        raise AuthError(503, "bot_not_configured", f"{path} does not match bot.schema.json")
    return BotConfig(
        url=raw["url"].rstrip("/"),
        issuer=raw["issuer"],
        audience=raw["audience"],
        jwks_cache_seconds=raw.get("jwks_cache_seconds", 300),
        revocations_cache_seconds=raw.get("revocations_cache_seconds", 30),
        timeout_seconds=float(raw.get("timeout_seconds", 5)),
    )


class MainframeVerifier(JwtVerifier):
    def __init__(
        self,
        config: BotConfig,
        fetch: Fetch | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        get = fetch or http_get_json(config.timeout_seconds)
        super().__init__(
            issuer=config.issuer,
            audience=config.audience,
            keys=HttpJwks(
                f"{config.url}/v1/bot/mainframe/jwks", get, config.jwks_cache_seconds, clock
            ),
            revocations=HttpRevocations(
                f"{config.url}/v1/bot/mainframe/revocations",
                get,
                config.revocations_cache_seconds,
                clock,
            ),
            clock=clock,
        )

    @classmethod
    def from_paths(cls, paths: SzejoPaths) -> MainframeVerifier:
        return cls(load_bot_config(paths))
