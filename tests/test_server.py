from __future__ import annotations

import json
import shutil
import subprocess
import threading
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

import mainframe_fixture as mf
from fake_runner import FakeRunner
from szejo import audit, server
from szejo.discovery import SzejoPaths

REPO_ROOT = Path(__file__).resolve().parents[1]
SPEC = json.loads((REPO_ROOT / "api" / "openapi.json").read_text())
REGISTRY = Registry().with_resource(
    "urn:test", Resource.from_contents(SPEC, default_specification=DRAFT202012)
)
SANDBOX = "sb-fake01"
ROUTES = [
    ("GET", "/v1/build/apps", "/v1/build/apps", None),
    ("GET", "/v1/build/doctor", "/v1/build/doctor", None),
    ("GET", "/v1/build/services", "/v1/build/services", None),
    ("POST", "/v1/build/services/{id}/register", "/v1/build/services/example-api/register", None),
    ("POST", "/v1/build/sandboxes", "/v1/build/sandboxes", {"network": "none"}),
    ("GET", "/v1/build/sandboxes", "/v1/build/sandboxes", None),
    (
        "POST",
        "/v1/build/sandboxes/{id}/exec",
        f"/v1/build/sandboxes/{SANDBOX}/exec",
        {"argv": ["id"]},
    ),
    ("DELETE", "/v1/build/sandboxes/{id}", f"/v1/build/sandboxes/{SANDBOX}", None),
]


def operation(method: str, template: str) -> dict[str, Any]:
    return SPEC["paths"][template][method.lower()]


def scope_of(method: str, template: str) -> str:
    return operation(method, template)["security"][0]["mainframe"][0]


def response_schema(method: str, template: str, status: int) -> dict[str, Any] | None:
    content = operation(method, template)["responses"][str(status)].get("content")
    if not content:
        return None
    return content["application/json"]["schema"]


def validate(schema: dict[str, Any], instance: Any) -> None:
    ref = schema["$ref"].replace("#", "urn:test#", 1) if "$ref" in schema else None
    wrapped = (
        {"$ref": ref}
        if ref
        else {**schema, "items": {"$ref": "urn:test" + schema["items"]["$ref"]}}
    )
    Draft202012Validator(wrapped, registry=REGISTRY).validate(instance)


def _no_audit(_directory: str, names: list[str]) -> list[str]:
    return [name for name in names if name.startswith("audit")]


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    shutil.copytree(REPO_ROOT / ".szejo", root / ".szejo", ignore=_no_audit)
    service = json.loads((REPO_ROOT / ".szejo" / "service.example.json").read_text())
    (root / ".szejo" / "service.json").write_text(json.dumps(service), encoding="utf-8")
    return root


@pytest.fixture
def runner(monkeypatch: pytest.MonkeyPatch) -> FakeRunner:
    fake = FakeRunner().install(monkeypatch.setattr)
    fake.add(SANDBOX)
    return fake


class Client:
    def __init__(self, base: str, log: Path) -> None:
        self.base = base
        self.log = log

    def call(
        self,
        method: str,
        path: str,
        *,
        token: str | None = None,
        body: Any = None,
        raw: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], Any]:
        data = raw if raw is not None else (None if body is None else json.dumps(body).encode())
        request = urllib.request.Request(self.base + path, data=data, method=method)
        if data is not None:
            request.add_header("Content-Type", "application/json")
        if token:
            request.add_header("Authorization", f"Bearer {token}")
        for name, value in (headers or {}).items():
            request.add_header(name, value)
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                status, head, payload = response.status, dict(response.headers), response.read()
        except urllib.error.HTTPError as exc:
            status, head, payload = exc.code, dict(exc.headers), exc.read()
        return status, head, json.loads(payload) if payload else None

    def events(self) -> list[dict[str, Any]]:
        return audit.read_events(self.log) if self.log.exists() else []


@pytest.fixture
def client(repo: Path, runner: FakeRunner) -> Iterator[Client]:
    paths = SzejoPaths(root=repo, szejo_dir=repo / ".szejo")
    service = server.Service(paths, mf.verifier(), server.Settings(port=0))
    httpd = server.make_server(service, "127.0.0.1", 0, allow_non_loopback=False)
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05})
    thread.start()
    try:
        yield Client(f"http://127.0.0.1:{httpd.server_address[1]}", audit.resolve_path(repo))
    finally:
        httpd.shutdown()
        thread.join()
        httpd.server_close()


def token(*scopes: str, **overrides: Any) -> str:
    return mf.mint(mf.claims(scopes=list(scopes), **overrides))


def only_new_event(client: Client, before: int) -> dict[str, Any]:
    events = client.events()
    assert len(events) == before + 1
    return events[-1]


@pytest.mark.parametrize(("method", "template", "path", "body"), ROUTES)
def test_route_allowed_with_scope(
    client: Client, method: str, template: str, path: str, body: Any
) -> None:
    before = len(client.events())
    status, head, payload = client.call(
        method, path, token=token(scope_of(method, template)), body=body
    )
    expected = min(int(code) for code in operation(method, template)["responses"] if code < "300")
    assert status == expected, payload
    event = only_new_event(client, before)
    assert event["action"] == operation(method, template)["x-audit-event"]
    assert head["X-Szejo-Audit-Event"] == event["event_id"]
    assert event["data"]["actor"]["subject"] == mf.MACHINE
    schema = response_schema(method, template, status)
    if schema is None:
        assert payload is None
    else:
        validate(schema, payload)
    result = audit.verify(client.log)
    assert result.ok and result.chained
    assert not any(name.lower().startswith("access-control") for name in head)


@pytest.mark.parametrize(("method", "template", "path", "body"), ROUTES)
def test_route_forbidden_without_scope(
    client: Client, method: str, template: str, path: str, body: Any
) -> None:
    before = len(client.events())
    status, head, payload = client.call(method, path, token=token("build:llm"), body=body)
    assert status == 403
    validate({"$ref": "#/components/schemas/Error"}, payload)
    event = only_new_event(client, before)
    assert event["action"] == "build.auth.denied"
    assert event["data"]["status"] == 403
    assert event["data"]["actor"]["subject"] == mf.MACHINE
    assert head["X-Szejo-Audit-Event"] == event["event_id"]
    assert audit.verify(client.log).ok


@pytest.mark.parametrize(("method", "template", "path", "body"), ROUTES)
@pytest.mark.parametrize(
    "bad",
    [
        None,
        "not-a-token",
        "expired",
        "forged",
        "revoked-audience",
    ],
)
def test_route_unauthenticated(
    client: Client, method: str, template: str, path: str, body: Any, bad: str | None
) -> None:
    scope = scope_of(method, template)
    credentials = {
        None: None,
        "not-a-token": "not-a-token",
        "expired": token(scope, iat=1, nbf=1, exp=2),
        "forged": mf.mint(mf.claims(scopes=[scope]), signer=mf.private_key("another phrase")),
        "revoked-audience": token(scope, aud=["bot"]),
    }[bad]
    before = len(client.events())
    status, head, payload = client.call(method, path, token=credentials, body=body)
    assert status == 401
    assert head["WWW-Authenticate"].startswith("Bearer")
    validate({"$ref": "#/components/schemas/Error"}, payload)
    event = only_new_event(client, before)
    assert event["action"] == "build.auth.denied"
    assert event["data"] == {
        "operation_id": operation(method, template)["operationId"],
        "status": 401,
        "code": payload["error"]["code"],
    }
    assert head["X-Szejo-Audit-Event"] == event["event_id"]


IDENTITY_HEADERS = {
    "X-User": mf.PERSON,
    "X-Szejo-Subject": mf.PERSON,
    "X-Forwarded-User": mf.PERSON,
    "X-Scopes": "build:sandbox build:doctor",
    "X-Org": "00000000-0000-4000-8000-000000000000",
}


def test_header_identity_is_ignored(client: Client) -> None:
    status, _, _ = client.call("GET", "/v1/build/sandboxes", headers=IDENTITY_HEADERS)
    assert status == 401
    status, _, _ = client.call(
        "GET", "/v1/build/doctor", token=token("build:sandbox"), headers=IDENTITY_HEADERS
    )
    assert status == 403
    status, _, _ = client.call(
        "GET", "/v1/build/sandboxes", token=token("build:sandbox"), headers=IDENTITY_HEADERS
    )
    assert status == 200
    actor = client.events()[-1]["data"]["actor"]
    assert actor["subject"] == mf.MACHINE
    assert actor["org"] == mf.ORG


def test_revoked_token_is_401(repo: Path, runner: FakeRunner) -> None:
    jti = "6a1f2c3d-0000-4000-8000-0000000000aa"
    paths = SzejoPaths(root=repo, szejo_dir=repo / ".szejo")
    service = server.Service(paths, mf.verifier(revoked={jti}), server.Settings())
    httpd = server.make_server(service, "127.0.0.1", 0, allow_non_loopback=False)
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05})
    thread.start()
    try:
        c = Client(f"http://127.0.0.1:{httpd.server_address[1]}", audit.resolve_path(repo))
        status, _, _ = c.call("GET", "/v1/build/sandboxes", token=token("build:sandbox", jti=jti))
        assert status == 401
        assert c.events()[-1]["action"] == "build.auth.denied"
    finally:
        httpd.shutdown()
        thread.join()
        httpd.server_close()


def test_health_is_public_and_not_chained(
    client: Client, capfd: pytest.CaptureFixture[str]
) -> None:
    before = len(client.events())
    status, head, payload = client.call("GET", "/v1/build/health")
    assert status == 200
    assert payload == {"status": "ok"}
    assert len(client.events()) == before
    line = json.loads(capfd.readouterr().err.strip().splitlines()[-1])
    assert line["action"] == "build.health.checked"
    assert line["event_id"] == head["X-Szejo-Audit-Event"]


@pytest.mark.parametrize(
    ("path", "body", "status", "code"),
    [
        ("/v1/build/sandboxes", {"network": "none", "privileged": True}, 422, "invalid_body"),
        ("/v1/build/sandboxes", {"network": "host"}, 422, "invalid_body"),
        ("/v1/build/sandboxes", {"idle_minutes": 0}, 422, "invalid_body"),
        ("/v1/build/sandboxes", {"network": "egress-proxy"}, 422, "profile_mismatch"),
        ("/v1/build/sandboxes", {"egress_allowlist": ["example.com"]}, 422, "profile_mismatch"),
        (
            "/v1/build/sandboxes",
            {"secret_refs": ["vault://example/api-token#v1"]},
            422,
            "profile_mismatch",
        ),
        ("/v1/build/sandboxes", {"image": "attacker/image:latest"}, 422, "profile_mismatch"),
        ("/v1/build/sandboxes", {"user": "0:0"}, 422, "profile_mismatch"),
        (f"/v1/build/sandboxes/{SANDBOX}/exec", {"argv": []}, 422, "invalid_body"),
        (f"/v1/build/sandboxes/{SANDBOX}/exec", {"argv": ["id"], "tty": True}, 422, "invalid_body"),
        ("/v1/build/sandboxes/sb-nope/exec", {"argv": ["id"]}, 404, "not_found"),
        ("/v1/build/sandboxes/..%2Fx/exec", {"argv": ["id"]}, 404, "not_found"),
    ],
)
def test_rejected_requests_run_nothing_and_are_audited(
    client: Client, runner: FakeRunner, path: str, body: Any, status: int, code: str
) -> None:
    before = len(client.events())
    got, head, payload = client.call("POST", path, token=token("build:sandbox"), body=body)
    assert (got, payload["error"]["code"]) == (status, code)
    event = only_new_event(client, before)
    assert event["action"] == "build.request.rejected"
    assert head["X-Szejo-Audit-Event"] == event["event_id"]
    assert runner.created == []
    assert "vault://" not in json.dumps(event)


def test_body_that_is_not_json_is_400(client: Client) -> None:
    status, _, payload = client.call(
        "POST", "/v1/build/sandboxes", token=token("build:sandbox"), raw=b"{not json"
    )
    assert status == 400
    assert payload["error"]["code"] == "invalid_body"
    status, _, _ = client.call(
        "POST", "/v1/build/sandboxes", token=token("build:sandbox"), raw=b"[1]"
    )
    assert status == 400


def test_oversized_body_is_refused(client: Client) -> None:
    raw = json.dumps({"argv": ["x" * (server.MAX_BODY + 1)]}).encode()
    status, _, _ = client.call(
        "POST", f"/v1/build/sandboxes/{SANDBOX}/exec", token=token("build:sandbox"), raw=raw
    )
    assert status == 400


def test_unknown_route_and_method_are_rejected_without_cors(client: Client) -> None:
    status, head, _ = client.call("GET", "/v1/build/nope", token=token("build:sandbox"))
    assert status == 404
    status, head, _ = client.call(
        "OPTIONS", "/v1/build/sandboxes", headers={"Origin": "https://example.com"}
    )
    assert status == 405
    assert not any(name.lower().startswith("access-control") for name in head)
    assert client.events()[-1]["action"] == "build.request.rejected"
    status, _, _ = client.call("POST", "/v1/build/secrets/check", token=token("build:secrets"))
    assert status == 404


def test_profile_is_fixed_server_side(client: Client, runner: FakeRunner, repo: Path) -> None:
    repo_spec = json.loads((repo / ".szejo" / "sandbox.example.json").read_text())
    status, _, payload = client.call(
        "POST",
        "/v1/build/sandboxes",
        token=token("build:sandbox"),
        body={"image": repo_spec["image"], "network": "none", "secret_refs": []},
    )
    assert status == 201
    assert payload["network"] == "none"
    sandbox_id, spec = runner.created[-1]
    assert sandbox_id == payload["id"]
    assert spec.network == "none"
    assert spec.egress_allowlist == ()
    assert spec.secrets == ()
    assert spec.resources.memory == repo_spec["resources"]["memory"]
    assert spec.resources.pids == repo_spec["resources"]["pids"]


def test_exec_returns_captured_output(client: Client) -> None:
    status, _, payload = client.call(
        "POST",
        f"/v1/build/sandboxes/{SANDBOX}/exec",
        token=token("build:sandbox"),
        body={"argv": ["echo", "hi"]},
    )
    assert status == 200
    assert payload == {
        "exit_code": 0,
        "stdout": "fake runner, no container: echo hi\n",
        "stderr": "",
    }
    assert client.events()[-1]["data"]["command"] == ["echo", "hi"]


def test_delete_unknown_sandbox_is_404(client: Client) -> None:
    status, _, payload = client.call(
        "DELETE", "/v1/build/sandboxes/sb-nope", token=token("build:sandbox")
    )
    assert status == 404
    assert client.events()[-1]["action"] == "build.request.rejected"


def test_register_unknown_service_is_404(client: Client) -> None:
    status, _, _ = client.call(
        "POST", "/v1/build/services/no-such/register", token=token("build:discover")
    )
    assert status == 404


def test_every_call_extends_one_verified_chain(client: Client) -> None:
    for scopes in (("build:doctor",), ("build:llm",), ()):
        client.call("GET", "/v1/build/doctor", token=token(*scopes) if scopes else None)
    result = audit.verify(client.log)
    assert result.ok and result.chained and result.count == 3
    actions = [event["action"] for event in client.events()]
    assert actions == ["build.doctor.ran", "build.auth.denied", "build.auth.denied"]


def test_mainframe_unreachable_fails_closed(repo: Path, runner: FakeRunner) -> None:
    from szejo.auth import AuthError, BotConfig, MainframeVerifier

    def down(_url: str) -> Any:
        raise AuthError(503, "bot_unreachable", "could not reach Mainframe")

    config = BotConfig(url="https://bot.example.com", issuer=mf.ISSUER)
    paths = SzejoPaths(root=repo, szejo_dir=repo / ".szejo")
    service = server.Service(paths, MainframeVerifier(config, fetch=down), server.Settings())
    httpd = server.make_server(service, "127.0.0.1", 0, allow_non_loopback=False)
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05})
    thread.start()
    try:
        c = Client(f"http://127.0.0.1:{httpd.server_address[1]}", audit.resolve_path(repo))
        status, head, payload = c.call("GET", "/v1/build/doctor", token=token("build:doctor"))
        assert status == 503
        validate(response_schema("GET", "/v1/build/doctor", 503), payload)
        assert c.events()[-1]["action"] == "build.auth.denied"
        assert head["X-Szejo-Audit-Event"] == c.events()[-1]["event_id"]
    finally:
        httpd.shutdown()
        thread.join()
        httpd.server_close()


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.0.2.10"])
def test_non_loopback_needs_the_flag(repo: Path, host: str) -> None:
    paths = SzejoPaths(root=repo, szejo_dir=repo / ".szejo")
    service = server.Service(paths, mf.verifier(), server.Settings())
    with pytest.raises(ValueError, match="allow-non-loopback"):
        server.make_server(service, host, 0, allow_non_loopback=False)


def test_non_loopback_binds_with_the_flag(repo: Path) -> None:
    paths = SzejoPaths(root=repo, szejo_dir=repo / ".szejo")
    service = server.Service(paths, mf.verifier(), server.Settings())
    httpd = server.make_server(service, "0.0.0.0", 0, allow_non_loopback=True)
    httpd.server_close()


def test_default_settings_are_loopback(repo: Path) -> None:
    settings = server.load_settings(SzejoPaths(root=repo, szejo_dir=repo / ".szejo"))
    assert settings.host == "127.0.0.1"
    assert server.is_loopback(settings.host)


def test_shutdown_drains_in_flight_calls(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeRunner(exec_delay=0.5).install(monkeypatch.setattr)
    fake.add(SANDBOX)
    paths = SzejoPaths(root=repo, szejo_dir=repo / ".szejo")
    service = server.Service(paths, mf.verifier(), server.Settings())
    httpd = server.make_server(service, "127.0.0.1", 0, allow_non_loopback=False)
    loop = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05})
    loop.start()
    c = Client(f"http://127.0.0.1:{httpd.server_address[1]}", audit.resolve_path(repo))
    result: dict[str, Any] = {}

    def call() -> None:
        result["status"] = c.call(
            "POST",
            f"/v1/build/sandboxes/{SANDBOX}/exec",
            token=token("build:sandbox"),
            body={"argv": ["sleep"]},
        )[0]

    caller = threading.Thread(target=call)
    caller.start()
    deadline = threading.Event()
    while not any(e["action"] == "build.sandbox.executed" for e in c.events()):
        deadline.wait(0.02)
    httpd.shutdown()
    loop.join()
    httpd.server_close()
    caller.join(timeout=5)
    assert result["status"] == 200


@pytest.mark.docker
def test_real_sandbox_through_the_daemon(repo: Path) -> None:
    if (
        shutil.which("docker") is None
        or subprocess.run(["docker", "info"], capture_output=True, check=False).returncode
    ):
        pytest.skip("docker unavailable: inconclusive (cloud)")
    paths = SzejoPaths(root=repo, szejo_dir=repo / ".szejo")
    service = server.Service(paths, mf.verifier(), server.Settings())
    httpd = server.make_server(service, "127.0.0.1", 0, allow_non_loopback=False)
    loop = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05})
    loop.start()
    try:
        c = Client(f"http://127.0.0.1:{httpd.server_address[1]}", audit.resolve_path(repo))
        auth = token("build:sandbox")
        status, _, created = c.call("POST", "/v1/build/sandboxes", token=auth, body={})
        assert status == 201
        path = f"/v1/build/sandboxes/{created['id']}"
        status, _, result = c.call("POST", path + "/exec", token=auth, body={"argv": ["id", "-u"]})
        assert status == 200 and result["stdout"].strip() != "0"
        status, _, result = c.call(
            "POST",
            path + "/exec",
            token=auth,
            body={"argv": ["wget", "-T", "2", "http://example.com"]},
        )
        assert result["exit_code"] != 0
        assert c.call("DELETE", path, token=auth)[0] == 204
    finally:
        httpd.shutdown()
        loop.join()
        httpd.server_close()


def test_served_routes_are_exactly_the_implemented_build_routes() -> None:
    implemented = {
        op["operationId"]
        for path, item in SPEC["paths"].items()
        if path.startswith("/v1/build/")
        for op in item.values()
        if op["x-status"] == "implemented"
    }
    assert implemented == set(server.SERVED)
