from __future__ import annotations

import json
import logging
import pickle
import shutil
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from mainframe_fixture import ISSUER, SopsResolver, claims, mint, verifier
from szejo import audit
from szejo import sandbox as sandbox_mod
from szejo.auth import BotConfig
from szejo.clients import (
    ClientsError,
    client_from_service,
    load_network_client,
    parse_service_entry,
    resolve_client_secrets,
    write_client,
)
from szejo.discovery import find_szejo_paths
from szejo.doctor import run_doctor
from szejo.sandbox import SandboxError, parse_sandbox_spec, resolve_sandbox_secrets
from szejo.vault_ref import (
    Secret,
    VaultError,
    VaultRef,
    VaultRefError,
    VaultResolver,
    parse_ref,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SOPS_FILE = REPO_ROOT / ".szejo" / "secrets.example.sops.json"
FIXTURE_VALUE = "not-a-real-secret"
READ = "bot:vault:read:example"
AGE_KEY = REPO_ROOT / "tests" / "fixtures" / "age-test-key.txt"


@pytest.fixture
def age_key(monkeypatch: pytest.MonkeyPatch) -> None:
    if shutil.which("sops") is None:
        pytest.skip("sops not installed")
    monkeypatch.setenv("SZEJO_AGE_KEY_FILE", str(AGE_KEY))
    monkeypatch.chdir(REPO_ROOT)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("vault://example/example_token", VaultRef("example", "example_token", None)),
        ("vault://atlas/virustotal#v2", VaultRef("atlas", "virustotal", 2)),
        ("vault://bot/a.b_c-d#v10", VaultRef("bot", "a.b_c-d", 10)),
    ],
)
def test_parse_round_trips(text: str, expected: VaultRef) -> None:
    assert parse_ref(text) == expected
    assert str(parse_ref(text)) == text


@pytest.mark.parametrize(
    "bad",
    [
        "vault:/x/y",
        "https://x/y",
        "vault://x",
        "vault://Atlas/key",
        "vault://atlas/key#v",
        "vault://atlas/key#v0",
        "vault://atlas/key#2",
        "vault://atlas/key/extra",
        " vault://atlas/key",
        "vault://atlas/key\n",
        "hunter2-dummy-value",
        None,
        42,
    ],
)
def test_malformed_refs_are_rejected_without_echoing_them(bad: Any) -> None:
    with pytest.raises(VaultRefError) as caught:
        parse_ref(bad)
    if isinstance(bad, str) and bad.strip():
        assert bad.strip() not in str(caught.value)


def test_secret_never_prints_or_pickles() -> None:
    secret = Secret("dummy-secret-value-xyz", VaultRef("example", "k", 1))
    assert secret.reveal() == "dummy-secret-value-xyz"
    for rendered in (repr(secret), str(secret), f"{secret}", f"{secret!r}", f"{secret}"):
        assert "dummy-secret-value-xyz" not in rendered
    assert "dummy-secret-value-xyz" not in repr({"k": secret})
    with pytest.raises(TypeError):
        pickle.dumps(secret)


def test_sops_test_resolver_resolves_by_reference(age_key: None) -> None:
    resolver = SopsResolver(SOPS_FILE)
    token = mint(claims(scopes=[READ]))
    secret = resolver.resolve(parse_ref("vault://example/example_token#v1"), token)
    assert secret.reveal() == FIXTURE_VALUE
    assert str(secret.ref) == "vault://example/example_token#v1"


def test_sops_test_resolver_enforces_the_service_scope(age_key: None) -> None:
    resolver = SopsResolver(SOPS_FILE)
    token = mint(claims(scopes=["bot:vault:read:atlas"]))
    with pytest.raises(VaultError) as caught:
        resolver.resolve(parse_ref("vault://example/example_token"), token)
    assert caught.value.status == 403


class FakeVault(BaseHTTPRequestHandler):
    store = {("example", "example_token"): {1: "dummy-v1-value", 2: "dummy-v2-value"}}
    requests: list[dict[str, Any]] = []
    answer_with: dict[str, Any] | None = None

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length))
        auth = self.headers.get("Authorization", "")
        self.requests.append({"path": self.path, "body": body, "auth": auth})
        if self.path != "/v1/bot/vault/read":
            return self._send(404, {"error": {"code": "not_found", "message": "no route"}})
        try:
            identity = verifier().verify(auth.removeprefix("Bearer "))
        except Exception:
            return self._send(401, {"error": {"code": "unauthenticated", "message": "no"}})
        try:
            ref = parse_ref(body.get("ref"))
        except VaultRefError:
            return self._send(422, {"error": {"code": "invalid_ref", "message": "bad ref"}})
        if ref.read_scope not in identity.scopes:
            return self._send(403, {"error": {"code": "forbidden", "message": "scope"}})
        versions = self.store.get((ref.service, ref.name))
        if not versions:
            return self._send(404, {"error": {"code": "not_found", "message": "none"}})
        version = ref.version or max(versions)
        if version not in versions:
            return self._send(404, {"error": {"code": "not_found", "message": "none"}})
        answer = {
            "ref": f"vault://{ref.service}/{ref.name}#v{version}",
            "version": version,
            "value": versions[version],
        }
        self._send(200, self.answer_with or answer)

    def _send(self, status: int, body: Any) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_: Any) -> None:
        return


@pytest.fixture
def vault() -> Any:
    FakeVault.requests = []
    FakeVault.answer_with = None
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeVault)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}"
    yield VaultResolver(BotConfig(url=url, issuer=ISSUER))
    server.shutdown()
    server.server_close()


def test_vault_resolver_reads_latest_and_pinned_versions(vault: VaultResolver) -> None:
    token = mint(claims(scopes=[READ]))
    latest = vault.resolve(parse_ref("vault://example/example_token"), token)
    pinned = vault.resolve(parse_ref("vault://example/example_token#v1"), token)
    assert (latest.reveal(), str(latest.ref)) == (
        "dummy-v2-value",
        "vault://example/example_token#v2",
    )
    assert (pinned.reveal(), str(pinned.ref)) == (
        "dummy-v1-value",
        "vault://example/example_token#v1",
    )
    request = FakeVault.requests[0]
    assert request["path"] == "/v1/bot/vault/read"
    assert request["body"] == {"ref": "vault://example/example_token"}
    assert request["auth"] == f"Bearer {token}"


@pytest.mark.parametrize(
    ("ref", "scopes", "status"),
    [
        ("vault://example/example_token", ["bot:vault:read:atlas"], 403),
        ("vault://example/missing", [READ], 404),
        ("vault://example/example_token#v9", [READ], 404),
    ],
)
def test_vault_resolver_maps_refusals(
    vault: VaultResolver, ref: str, scopes: list[str], status: int
) -> None:
    with pytest.raises(VaultError) as caught:
        vault.resolve(parse_ref(ref), mint(claims(scopes=scopes)))
    assert caught.value.status == status


def test_vault_resolver_401_on_a_bad_token(vault: VaultResolver) -> None:
    with pytest.raises(VaultError) as caught:
        vault.resolve(parse_ref("vault://example/example_token"), "a.b.c")
    assert caught.value.status == 401


@pytest.mark.parametrize(
    "answer",
    [
        {"ref": "vault://example/other#v1", "version": 1, "value": "dummy-other"},
        {"ref": "vault://example/example_token", "version": 1, "value": "dummy-unpinned"},
        {"ref": "vault://example/example_token#v2", "version": 2, "value": 7},
        {"value": "dummy-no-ref"},
    ],
)
def test_vault_resolver_refuses_odd_answers_without_leaking_them(
    vault: VaultResolver, answer: dict[str, Any]
) -> None:
    FakeVault.answer_with = answer
    with pytest.raises(VaultError) as caught:
        vault.resolve(parse_ref("vault://example/example_token"), mint(claims(scopes=[READ])))
    assert caught.value.status == 502
    assert str(answer.get("value")) not in str(caught.value)


def test_unreachable_vault_fails_closed() -> None:
    config = BotConfig(url="http://127.0.0.1:9", issuer=ISSUER, timeout_seconds=0.5)
    resolver = VaultResolver(config)
    with pytest.raises(VaultError) as caught:
        resolver.resolve(parse_ref("vault://example/k"), mint(claims(scopes=[READ])))
    assert caught.value.status == 503


def test_client_secrets_are_refs_and_resolve_at_use_time(
    vault: VaultResolver, tmp_path: Path
) -> None:
    root = tmp_path / "repo"
    shutil.copytree(REPO_ROOT / ".szejo", root / ".szejo")
    paths = find_szejo_paths(root)
    raw = json.loads((REPO_ROOT / ".szejo" / "service.example.json").read_text())["services"][0]
    raw["secrets"] = {"API_KEY": "vault://example/example_token#v1"}
    service = parse_service_entry(raw, "services[0]")
    client = client_from_service(service, status="present", existing=None)
    write_client(paths, client)
    written = (root / "network" / "clients" / f"{client.id}.json").read_text()
    assert '"API_KEY": "vault://example/example_token#v1"' in written
    assert "dummy-v1-value" not in written
    loaded = load_network_client(root / "network" / "clients" / f"{client.id}.json", paths)
    resolved = resolve_client_secrets(loaded, vault, mint(claims(scopes=[READ])))
    assert resolved["API_KEY"].reveal() == "dummy-v1-value"


@pytest.mark.parametrize(
    "secrets",
    [
        {"API_KEY": "dummy-plain-value"},
        {"api_key": "vault://example/example_token"},
        ["vault://example/example_token"],
    ],
)
def test_service_secrets_must_be_named_refs(secrets: Any) -> None:
    raw = json.loads((REPO_ROOT / ".szejo" / "service.example.json").read_text())["services"][0]
    raw["secrets"] = secrets
    with pytest.raises(ClientsError) as caught:
        parse_service_entry(raw, "services[0]")
    assert "dummy-plain-value" not in str(caught.value)


def sandbox_raw(**extra: Any) -> dict[str, Any]:
    raw = json.loads((REPO_ROOT / ".szejo" / "sandbox.example.json").read_text())
    raw.update(extra)
    return raw


def test_sandbox_sees_secret_names_never_values(vault: VaultResolver) -> None:
    spec = parse_sandbox_spec(sandbox_raw(secrets={"API_KEY": "vault://example/example_token"}))
    paths = find_szejo_paths(REPO_ROOT)
    args = sandbox_mod._hardening_args(spec, "sb-test01", sandbox_mod.ROLE_ACTIVE, paths)
    assert "SZEJO_SECRET_NAMES=API_KEY" in args
    assert not any("vault://" in arg or "dummy-v" in arg for arg in args)
    resolved = resolve_sandbox_secrets(spec, vault, mint(claims(scopes=[READ])))
    assert resolved["API_KEY"].reveal() == "dummy-v2-value"


def test_sandbox_refuses_secret_values() -> None:
    with pytest.raises(SandboxError) as caught:
        parse_sandbox_spec(sandbox_raw(secrets={"API_KEY": "dummy-plain-value"}))
    assert "dummy-plain-value" not in str(caught.value)


def test_resolved_values_never_reach_logs_audit_or_output(
    vault: VaultResolver,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    caplog.set_level(logging.DEBUG)
    path = tmp_path / "audit.json"
    token = mint(claims(scopes=[READ]))
    secret = vault.resolve(parse_ref("vault://example/example_token"), token)
    logging.getLogger("szejo").info("resolved %s", secret)
    print(secret, repr(secret))
    audit.append(path, audit.SANDBOX_EXECUTED, {"ref": str(secret.ref), "shown": repr(secret)})
    errors: list[str] = []
    for bad in ("vault://example/missing", "vault://example/example_token#v9"):
        try:
            vault.resolve(parse_ref(bad), token)
        except VaultError as exc:
            errors.append(f"{exc!s} {exc!r}")
    captured = capsys.readouterr()
    everything = "\n".join([caplog.text, captured.out, captured.err, path.read_text(), *errors])
    for value in ("dummy-v1-value", "dummy-v2-value"):
        assert value not in everything
    for part in token.split("."):
        assert part not in everything


def test_doctor_never_echoes_a_value_put_where_a_ref_belongs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = tmp_path / "repo"
    shutil.copytree(REPO_ROOT / ".szejo", root / ".szejo")
    (root / ".szejo" / "sandbox.json").write_text(
        json.dumps(sandbox_raw(secrets={"API_KEY": "dummy-plain-value", "bad name": "x"}))
    )
    assert run_doctor(find_szejo_paths(root)) == 1
    captured = capsys.readouterr()
    assert "/secrets/API_KEY: must be a vault://service/name#vN reference" in captured.err
    assert "dummy-plain-value" not in captured.err + captured.out
    assert "dummy-plain-value" not in (root / ".szejo" / "audit.json").read_text()
