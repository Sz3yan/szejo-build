from __future__ import annotations

import base64
import hashlib
import json
import shutil
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

sys.path.insert(0, str(Path(__file__).resolve().parent))

from fake_runner import FakeRunner  # noqa: E402
from szejo import audit, scopes, server  # noqa: E402
from szejo.auth import BotConfig, MainframeVerifier  # noqa: E402
from szejo.discovery import SzejoPaths  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]
SPEC = json.loads((REPO_ROOT / "api" / "openapi.json").read_text())
REGISTRY = Registry().with_resource(
    "urn:api", Resource.from_contents(SPEC, default_specification=DRAFT202012)
)
TEST_KEY = scopes.load_test_key(REPO_ROOT / "tests" / "fixtures" / "mainframe-test-key.json")
ATLAS_MACHINE = "machine:6a1f2c3d-0000-4000-8000-0000000000a7"
ATLAS_ORG = "6a1f2c3d-0000-4000-8000-000000000001"
ATLAS_KEY_ID = "atlas001"
ATLAS_KEY = "".join(["szk_", ATLAS_KEY_ID, "_", "dummy-not-a-real-key-" * 2, "x"])
ANALYSE_KEY_ID = "atlas002"
ANALYSE_KEY = "".join(["szk_", ANALYSE_KEY_ID, "_", "dummy-not-a-real-key-" * 2, "y"])
ATLAS_PROFILE = {"network": "none", "egress_allowlist": [], "secret_refs": []}


def schema(name: str) -> Draft202012Validator:
    return Draft202012Validator({"$ref": f"urn:api#/components/schemas/{name}"}, registry=REGISTRY)


class FakeMainframe:
    def __init__(self) -> None:
        self.keys = {
            ATLAS_KEY_ID: (hashlib.sha256(ATLAS_KEY.encode()).hexdigest(), {"build:sandbox"}),
            ANALYSE_KEY_ID: (hashlib.sha256(ANALYSE_KEY.encode()).hexdigest(), {"atlas:analyse"}),
        }
        self.revoked: list[str] = []

    def exchange(self, authorization: str, request: dict[str, Any]) -> tuple[int, Any]:
        schema("TokenRequest").validate(request)
        scheme, _, key = authorization.partition(" ")
        parts = key.split("_", 2)
        if scheme != "Bearer" or len(parts) != 3 or parts[0] != "szk":
            return 401, {"error": {"code": "invalid_key", "message": "scoped key required"}}
        stored = self.keys.get(parts[1])
        if stored is None or stored[0] != hashlib.sha256(key.encode()).hexdigest():
            return 401, {"error": {"code": "invalid_key", "message": "unknown scoped key"}}
        granted = set(request.get("scopes") or stored[1])
        if not granted <= stored[1]:
            return 403, {"error": {"code": "insufficient_scope", "message": "beyond the key"}}
        token = scopes.mint_test(
            TEST_KEY,
            sorted(granted),
            audience=request.get("audience", ["build"]),
            ttl=900,
            subject=ATLAS_MACHINE,
            org=ATLAS_ORG,
            key_id=parts[1],
        )
        claims = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "==").decode())
        body = {
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": 900,
            "jti": claims["jti"],
            "token_use": "machine",
            "scopes": claims["scopes"],
        }
        schema("AccessToken").validate(body)
        return 200, body

    def handler(self) -> type[BaseHTTPRequestHandler]:
        mainframe = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_: Any) -> None:
                return

            def _send(self, status: int, body: Any) -> None:
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:
                if self.path == "/v1/bot/mainframe/jwks":
                    self._send(200, scopes.test_jwks(TEST_KEY))
                elif self.path == "/v1/bot/mainframe/revocations":
                    self._send(200, {"revoked": [{"jti": jti} for jti in mainframe.revoked]})
                else:
                    self._send(404, {"error": {"code": "not_found", "message": "no route"}})

            def do_POST(self) -> None:
                if self.path != "/v1/bot/mainframe/token":
                    self._send(404, {"error": {"code": "not_found", "message": "no route"}})
                    return
                length = int(self.headers.get("Content-Length") or 0)
                request = json.loads(self.rfile.read(length) or b"{}")
                self._send(*mainframe.exchange(self.headers.get("Authorization", ""), request))

        return Handler


@contextmanager
def serving(httpd: Any) -> Iterator[str]:
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05})
    thread.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_address[1]}"
    finally:
        httpd.shutdown()
        thread.join()
        httpd.server_close()


def call(
    method: str, url: str, *, bearer: str | None = None, body: Any = None
) -> tuple[int, dict[str, str], Any]:
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data=data, method=method)
    request.add_header("Content-Type", "application/json")
    if bearer:
        request.add_header("Authorization", f"Bearer {bearer}")
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            status, head, raw = response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as exc:
        status, head, raw = exc.code, dict(exc.headers), exc.read()
    return status, head, json.loads(raw) if raw else None


@contextmanager
def stack(root: Path, setattr_: Callable[..., Any]) -> Iterator[dict[str, Any]]:
    runner = FakeRunner().install(setattr_)
    mainframe = FakeMainframe()
    with serving(HTTPServer(("127.0.0.1", 0), mainframe.handler())) as bot_url:
        config = BotConfig(url=bot_url, issuer=TEST_KEY["issuer"])
        paths = SzejoPaths(root=root, szejo_dir=root / ".szejo")
        service = server.Service(paths, MainframeVerifier(config), server.Settings())
        httpd = server.make_server(service, "127.0.0.1", 0, allow_non_loopback=False)
        with serving(httpd) as build_url:
            yield {
                "bot": bot_url,
                "build": build_url,
                "runner": runner,
                "mainframe": mainframe,
                "log": audit.resolve_path(root),
            }


def handshake(env: dict[str, Any], say: Callable[[str], None] = lambda _l: None) -> list[Any]:
    bot, build = env["bot"], env["build"]
    status, head, issued = call(
        "POST",
        f"{bot}/v1/bot/mainframe/token",
        bearer=ATLAS_KEY,
        body={"scopes": ["build:sandbox"], "audience": ["build"]},
    )
    say(f"1. POST /v1/bot/mainframe/token (scoped key) -> {status}, scopes {issued['scopes']}")
    assert status == 200 and head["Cache-Control"] == "no-store"
    token = issued["access_token"]
    status, head, created = call(
        "POST", f"{build}/v1/build/sandboxes", bearer=token, body=ATLAS_PROFILE
    )
    say(f"2. POST /v1/build/sandboxes {json.dumps(ATLAS_PROFILE)} -> {status} {created}")
    assert status == 201
    sandbox = f"{build}/v1/build/sandboxes/{created['id']}"
    status, _, result = call("POST", f"{sandbox}/exec", bearer=token, body={"argv": ["id", "-u"]})
    say(f'3. POST .../{created["id"]}/exec {{"argv": ["id", "-u"]}} -> {status} {result}')
    assert status == 200
    status, _, _ = call("DELETE", sandbox, bearer=token)
    say(f"4. DELETE .../{created['id']} -> {status}")
    assert status == 204
    events = audit.read_events(env["log"])
    say(f"audit: {[event['action'] for event in events]}, chain ok={audit.verify(env['log']).ok}")
    return [issued, created, result, events]


def _no_audit(_directory: str, names: list[str]) -> list[str]:
    return [name for name in names if name.startswith("audit")]


def make_repo(base: Path) -> Path:
    root = base / "repo"
    shutil.copytree(REPO_ROOT / ".szejo", root / ".szejo", ignore=_no_audit)
    return root


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[dict[str, Any]]:
    with stack(make_repo(tmp_path), monkeypatch.setattr) as running:
        yield running


def test_atlas_runs_key_token_create_exec_delete(env: dict[str, Any]) -> None:
    issued, created, result, events = handshake(env)
    assert issued["token_use"] == "machine" and issued["scopes"] == ["build:sandbox"]
    schema("Sandbox").validate(created)
    assert created["network"] == "none"
    schema("SandboxExecResult").validate(result)
    assert [event["action"] for event in events] == [
        "build.sandbox.created",
        "build.sandbox.executed",
        "build.sandbox.removed",
    ]
    for event in events:
        assert event["data"]["actor"]["subject"] == ATLAS_MACHINE
        assert event["data"]["actor"]["jti"] == issued["jti"]
        assert issued["access_token"] not in json.dumps(event)
    assert audit.verify(env["log"]).ok
    sandbox_id, spec = env["runner"].created[0]
    assert sandbox_id == created["id"]
    assert (spec.network, spec.egress_allowlist, spec.secrets) == ("none", (), ())


def test_scoped_key_is_never_accepted_by_build(env: dict[str, Any]) -> None:
    status, _, payload = call(
        "POST", f"{env['build']}/v1/build/sandboxes", bearer=ATLAS_KEY, body=ATLAS_PROFILE
    )
    assert status == 401
    assert ATLAS_KEY not in json.dumps(audit.read_events(env["log"]))
    assert env["runner"].created == []


def test_a_key_without_build_sandbox_gets_403(env: dict[str, Any]) -> None:
    status, _, issued = call(
        "POST", f"{env['bot']}/v1/bot/mainframe/token", bearer=ANALYSE_KEY, body={}
    )
    assert status == 200 and issued["scopes"] == ["atlas:analyse"]
    status, _, _ = call(
        "POST",
        f"{env['build']}/v1/build/sandboxes",
        bearer=issued["access_token"],
        body=ATLAS_PROFILE,
    )
    assert status == 403
    assert audit.read_events(env["log"])[-1]["action"] == "build.auth.denied"
    status, _, _ = call(
        "POST",
        f"{env['bot']}/v1/bot/mainframe/token",
        bearer=ANALYSE_KEY,
        body={"scopes": ["build:sandbox"]},
    )
    assert status == 403


def test_revoked_token_stops_the_handshake(env: dict[str, Any]) -> None:
    _, _, issued = call("POST", f"{env['bot']}/v1/bot/mainframe/token", bearer=ATLAS_KEY, body={})
    env["mainframe"].revoked.append(issued["jti"])
    status, _, _ = call(
        "POST",
        f"{env['build']}/v1/build/sandboxes",
        bearer=issued["access_token"],
        body=ATLAS_PROFILE,
    )
    assert status == 401


@pytest.mark.parametrize(
    "body",
    [
        {"network": "egress-proxy"},
        {"secret_refs": ["vault://atlas/virustotal#v2"]},
        {"network": "none", "tenant": "acme"},
    ],
)
def test_atlas_cannot_widen_the_profile(env: dict[str, Any], body: dict[str, Any]) -> None:
    _, _, issued = call("POST", f"{env['bot']}/v1/bot/mainframe/token", bearer=ATLAS_KEY, body={})
    status, _, _ = call(
        "POST", f"{env['build']}/v1/build/sandboxes", bearer=issued["access_token"], body=body
    )
    assert status == 422
    assert env["runner"].created == []


def test_mint_test_tokens_work_against_the_same_daemon(env: dict[str, Any]) -> None:
    token = scopes.mint_test(TEST_KEY, ["build:sandbox"])
    status, _, _ = call("GET", f"{env['build']}/v1/build/sandboxes", bearer=token)
    assert status == 200


def main() -> int:
    class Patch:
        def __init__(self) -> None:
            self.saved: list[tuple[Any, str, Any]] = []

        def __call__(self, target: Any, name: str, value: Any) -> None:
            self.saved.append((target, name, getattr(target, name)))
            setattr(target, name, value)

        def undo(self) -> None:
            for target, name, value in reversed(self.saved):
                setattr(target, name, value)

    patch = Patch()
    with tempfile.TemporaryDirectory() as tmp:
        try:
            with stack(make_repo(Path(tmp)), patch) as running:
                print("fake Mainframe (test key) and szejod (fake runner, no Docker) on loopback")
                handshake(running, print)
        finally:
            patch.undo()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
