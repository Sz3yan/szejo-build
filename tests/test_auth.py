from __future__ import annotations

import json
import shutil
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from mainframe_fixture import (
    ISSUER,
    KID,
    claims,
    jwk,
    jwks,
    mint,
    person_claims,
    private_key,
    verifier,
)
from szejo.auth import (
    AuthError,
    BotConfig,
    HttpJwks,
    MainframeVerifier,
    authenticate,
    bearer_token,
    load_bot_config,
    parse_jwks,
    require_scope,
)
from szejo.discovery import find_szejo_paths

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_valid_machine_token_gives_identity_from_claims() -> None:
    payload = claims(scopes=["build:sandbox", "build:doctor"])
    identity = verifier().verify(mint(payload))
    assert identity.subject == payload["sub"]
    assert identity.org == payload["org"]
    assert identity.scopes == {"build:sandbox", "build:doctor"}
    assert identity.token_use == "machine"
    assert identity.jti == payload["jti"]


def test_person_step_up_token_may_carry_build_approve() -> None:
    now = int(time.time())
    payload = person_claims(scopes=["build:approve"], step_up_at=now - 10, exp=now + 300)
    identity = verifier().verify(mint(payload))
    require_scope(identity, "build:approve", "person")


def other_key_token() -> str:
    return mint(claims(), signer=private_key("an attacker's key"))


def tampered_claims_token() -> str:
    good = mint(claims(scopes=["build:sandbox"]))
    head, _, signature = good.split(".")
    forged = mint(claims(scopes=["build:sandbox", "build:approve"])).split(".")[1]
    return f"{head}.{forged}.{signature}"


now = int(time.time())

REJECTED = {
    "expired": lambda: mint(claims(iat=now - 1200, nbf=now - 1200, exp=now - 600)),
    "not yet valid": lambda: mint(claims(nbf=now + 600, exp=now + 900)),
    "too long lived": lambda: mint(claims(exp=now + 3600)),
    "forged signature": other_key_token,
    "tampered claims": tampered_claims_token,
    "alg none": lambda: mint(header={"alg": "none", "typ": "at+jwt", "kid": KID}),
    "alg HS256": lambda: mint(header={"alg": "HS256", "typ": "at+jwt", "kid": KID}),
    "typ JWT": lambda: mint(header={"alg": "EdDSA", "typ": "JWT", "kid": KID}),
    "unknown kid": lambda: mint(header={"alg": "EdDSA", "typ": "at+jwt", "kid": "nope"}),
    "extra header": lambda: mint(
        header={"alg": "EdDSA", "typ": "at+jwt", "kid": KID, "jku": "https://example.com/k"}
    ),
    "wrong issuer": lambda: mint(claims(iss="https://elsewhere.example.com")),
    "wrong audience": lambda: mint(claims(aud=["bot"])),
    "audience not a list": lambda: mint(claims(aud="build")),
    "machine with build:approve": lambda: mint(claims(scopes=["build:approve"])),
    "person approve without step-up": lambda: mint(
        person_claims(scopes=["build:approve"], exp=now + 300)
    ),
    "approve token too long lived": lambda: mint(
        person_claims(scopes=["build:approve"], step_up_at=now, exp=now + 600)
    ),
    "approve from a stale step-up": lambda: mint(
        person_claims(scopes=["build:approve"], step_up_at=now - 900, exp=now + 300)
    ),
    "subject does not match token_use": lambda: mint(claims(sub=person_claims()["sub"])),
    "machine without key_id": lambda: mint(claims(key_id=None)),
    "machine with sid": lambda: mint(claims(sid="s1")),
    "person without sid": lambda: mint(person_claims(sid=None)),
    "unknown token_use": lambda: mint(claims(token_use="service")),
    "missing jti": lambda: mint(claims(jti=None)),
    "extra claim": lambda: mint(claims(email="someone@example.com")),
    "bad scope": lambda: mint(claims(scopes=["deploy everything"])),
    "string times": lambda: mint(claims(exp=str(now + 600))),
    "not a jws": lambda: "not-a-token",
    "garbage parts": lambda: "a.b.c",
}


@pytest.mark.parametrize("case", sorted(REJECTED))
def test_bad_tokens_are_401(case: str) -> None:
    with pytest.raises(AuthError) as caught:
        verifier().verify(REJECTED[case]())
    assert caught.value.status == 401, caught.value


def test_revoked_token_is_401() -> None:
    payload = claims()
    with pytest.raises(AuthError) as caught:
        verifier(revoked={payload["jti"]}).verify(mint(payload))
    assert caught.value.status == 401
    assert caught.value.code == "revoked_token"


def test_missing_scope_or_token_use_is_403() -> None:
    identity = verifier().verify(mint(claims(scopes=["build:doctor"])))
    with pytest.raises(AuthError) as caught:
        require_scope(identity, "build:sandbox")
    assert caught.value.status == 403
    with pytest.raises(AuthError) as caught:
        require_scope(identity, "build:doctor", "person")
    assert caught.value.status == 403


def test_header_claimed_identity_is_ignored() -> None:
    token = mint(claims(scopes=["build:doctor"]))
    headers = {
        "Authorization": f"Bearer {token}",
        "X-User": "person:6a1f2c3d-0000-4000-8000-00000000ffff",
        "X-User-Id": "admin",
        "X-Forwarded-User": "admin",
        "X-Scopes": "build:sandbox build:approve",
        "X-Tenant": "another-org",
    }
    identity = authenticate(headers, verifier(), "build:doctor")
    assert identity.subject == claims()["sub"]
    assert identity.scopes == {"build:doctor"}
    with pytest.raises(AuthError) as caught:
        authenticate(headers, verifier(), "build:sandbox")
    assert caught.value.status == 403


@pytest.mark.parametrize(
    "headers",
    [{}, {"Authorization": ""}, {"Authorization": "Basic abc"}, {"X-User": "admin"}],
)
def test_no_bearer_token_is_401(headers: dict[str, str]) -> None:
    with pytest.raises(AuthError) as caught:
        bearer_token(headers)
    assert caught.value.status == 401


def test_jwks_rejects_private_members_and_other_key_types() -> None:
    with pytest.raises(ValueError):
        parse_jwks({"keys": [{**jwk(), "d": "A" * 43}]})
    with pytest.raises(ValueError):
        parse_jwks({"keys": [{**jwk(), "kty": "RSA"}]})
    with pytest.raises(ValueError):
        parse_jwks({"keys": []})
    assert set(parse_jwks(jwks())) == {KID}


def test_jwks_is_cached_and_refetched_on_unknown_kid_or_expiry() -> None:
    calls: list[str] = []
    clock = [1000.0]
    rotated = private_key("rotated fixture key")
    documents = [jwks(), {"keys": [jwk(), jwk(rotated, kid="rotated")]}]

    def fetch(url: str) -> Any:
        calls.append(url)
        return documents[min(len(calls) - 1, 1)]

    keys = HttpJwks("https://bot.example.com/v1/bot/mainframe/jwks", fetch, 300, lambda: clock[0])
    assert keys.get(KID) is not None
    assert keys.get(KID) is not None
    assert len(calls) == 1
    clock[0] += 5
    assert keys.get("rotated") is not None
    assert len(calls) == 2
    clock[0] += 0.1
    assert keys.get("never-published") is None
    assert len(calls) == 2
    clock[0] += 400
    keys.get(KID)
    assert len(calls) == 3


class FakeMainframe(BaseHTTPRequestHandler):
    revoked: list[dict[str, Any]] = []
    hits: list[str] = []

    def do_GET(self) -> None:
        self.hits.append(self.path)
        if self.path == "/v1/bot/mainframe/jwks":
            body: Any = jwks()
        elif self.path == "/v1/bot/mainframe/revocations":
            body = {"generated_at": "2026-12-08T00:00:00Z", "revoked": self.revoked}
        else:
            self.send_response(404)
            self.end_headers()
            return
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_: Any) -> None:
        return


@pytest.fixture
def mainframe_url() -> Any:
    FakeMainframe.revoked = []
    FakeMainframe.hits = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeMainframe)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def test_mainframe_verifier_over_http_against_a_fake_mainframe(mainframe_url: str) -> None:
    config = BotConfig(url=mainframe_url, issuer=ISSUER, revocations_cache_seconds=0)
    mainframe = MainframeVerifier(config)
    payload = claims()
    assert mainframe.verify(mint(payload)).jti == payload["jti"]
    FakeMainframe.revoked.append({"jti": payload["jti"], "exp": payload["exp"]})
    with pytest.raises(AuthError) as caught:
        mainframe.verify(mint(payload))
    assert caught.value.code == "revoked_token"
    assert "/v1/bot/mainframe/jwks" in FakeMainframe.hits
    assert "/v1/bot/mainframe/revocations" in FakeMainframe.hits


def test_unreachable_mainframe_fails_closed() -> None:
    config = BotConfig(url="http://127.0.0.1:9", issuer=ISSUER, timeout_seconds=0.5)
    with pytest.raises(AuthError) as caught:
        MainframeVerifier(config).verify(mint(claims()))
    assert caught.value.status == 503


def test_plain_http_to_a_remote_host_is_refused() -> None:
    config = BotConfig(url="http://bot.example.com", issuer=ISSUER)
    with pytest.raises(AuthError) as caught:
        MainframeVerifier(config).verify(mint(claims()))
    assert caught.value.code == "bot_unreachable"


def test_bot_config_comes_from_szejo_and_is_validated(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    shutil.copytree(REPO_ROOT / ".szejo", root / ".szejo")
    paths = find_szejo_paths(root)
    with pytest.raises(AuthError) as caught:
        load_bot_config(paths)
    assert caught.value.code == "bot_not_configured"
    example = json.loads((root / ".szejo" / "bot.example.json").read_text())
    (root / ".szejo" / "bot.json").write_text(json.dumps(example))
    config = load_bot_config(paths)
    assert config.url == "https://bot.example.com"
    assert config.issuer == "https://mainframe.example.com"
    (root / ".szejo" / "bot.json").write_text(json.dumps({**example, "url": "http://example.com"}))
    with pytest.raises(AuthError):
        load_bot_config(paths)


def test_token_never_appears_in_error_messages() -> None:
    token = mint(claims(iss="https://elsewhere.example.com"))
    with pytest.raises(AuthError) as caught:
        verifier().verify(token)
    for part in token.split("."):
        assert part not in str(caught.value)
        assert part not in repr(caught.value)


AGENT = "6a1f2c3d-0000-4000-8000-000000000009"


def test_delegated_agent_credential_is_accepted_and_names_the_agent() -> None:
    now = int(time.time())
    payload = claims(scopes=["build:sandbox"], agent=AGENT, exp=now + 300)
    identity = verifier().verify(mint(payload))
    assert identity.agent == AGENT and identity.scopes == {"build:sandbox"}
    assert verifier().verify(mint(claims())).agent is None


@pytest.mark.parametrize("scope", ["build:approve", "bot:approve", "bot:admin"])
def test_delegated_agent_credential_never_carries_a_non_delegable_scope(scope: str) -> None:
    now = int(time.time())
    payload = claims(scopes=[scope], agent=AGENT, exp=now + 300)
    with pytest.raises(AuthError, match="delegated credential never carries") as error:
        verifier().verify(mint(payload))
    assert error.value.status == 401


def test_delegated_agent_credential_is_short_and_machine_only() -> None:
    now = int(time.time())
    with pytest.raises(AuthError):
        verifier().verify(mint(claims(agent=AGENT, exp=now + 600)))
    with pytest.raises(AuthError):
        verifier().verify(mint(person_claims(agent=AGENT, exp=now + 300)))
    with pytest.raises(AuthError):
        verifier().verify(mint(claims(agent=7, exp=now + 300)))
