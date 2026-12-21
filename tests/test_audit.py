from __future__ import annotations

import hashlib
import json
import multiprocessing
import re
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from szejo import audit
from szejo import sandbox as sandbox_mod
from szejo.cli import main
from szejo.clients import discover_clients, register_client
from szejo.discovery import find_szejo_paths
from szejo.doctor import run_doctor

REPO_ROOT = Path(__file__).resolve().parents[1]
API = REPO_ROOT / "api"
SPEC = json.loads((API / "openapi.json").read_text())
EVENT_SCHEMA = json.loads((API / "schemas" / "audit-event.v1.schema.json").read_text())
LOG_SCHEMA = json.loads((API / "schemas" / "audit-log.v1.schema.json").read_text())
PLANTED = (
    "".join(["AGE-SECRET-KEY-1", "Q" * 58]),
    "dummy-not-a-real-password-123",
    ".".join(["eyJ" + "dummyheader", "eyJ" + "dummypayload", "dummysignature"]),
    "".join(["szk_abcd1234_", "DUMMYdummy" * 4, "DUM"]),
)


def log_validator() -> Draft202012Validator:
    registry = Registry().with_resource(
        "https://example.com/szejo/api/v1/audit-event.v1.schema.json",
        Resource.from_contents(EVENT_SCHEMA),
    )
    return Draft202012Validator(LOG_SCHEMA, registry=registry)


def independent_hash(event: dict[str, Any]) -> str:
    body = {key: value for key, value in event.items() if key != "hash"}
    encoded = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def document(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def test_chain_intact_matches_the_contract_rule(tmp_path: Path) -> None:
    path = tmp_path / "audit.json"
    for index in range(3):
        audit.append(path, audit.DOCTOR_RAN, {"passed": True, "run": index})
    log = document(path)
    log_validator().validate(log)
    events = log["events"]
    assert [event["sequence"] for event in events] == [1, 2, 3]
    assert events[0]["previous_hash"] is None
    for before, event in zip(events, events[1:], strict=False):
        assert event["previous_hash"] == before["hash"]
    for event in events:
        assert event["source"] == "build"
        assert event["hash"] == independent_hash(event)
    result = audit.verify(path)
    assert result.ok and result.chained and result.count == 3


def test_file_is_written_like_szejo_bot(tmp_path: Path) -> None:
    path = tmp_path / "audit.json"
    audit.append(path, audit.DOCTOR_RAN, {"passed": True})
    raw = path.read_text(encoding="utf-8")
    log = json.loads(raw)
    assert raw == json.dumps(log, sort_keys=True, separators=(",", ":")) + "\n"
    assert (tmp_path / "audit.json.lock").exists()


@pytest.mark.parametrize(
    ("tamper", "first_break"),
    [
        (lambda events: events[1]["data"].update(passed=False), 2),
        (lambda events: events.pop(1), 2),
        (lambda events: events.insert(0, events.pop(2)), 1),
        (lambda events: events[2].update(action="build.sandbox.removed"), 3),
        (lambda events: events[0].update(extra=1), 1),
        (lambda events: events[2]["data"].update(token="x"), 3),
    ],
)
def test_tampered_event_is_reported_at_the_first_break(
    tmp_path: Path, tamper: Any, first_break: int
) -> None:
    path = tmp_path / "audit.json"
    for index in range(3):
        audit.append(path, audit.DOCTOR_RAN, {"passed": True, "run": index})
    log = document(path)
    tamper(log["events"])
    path.write_text(json.dumps(log), encoding="utf-8")
    result = audit.verify(path)
    assert not result.ok
    assert result.chained
    assert result.first_break == first_break
    with pytest.raises(audit.AuditError, match="broken"):
        audit.append(path, audit.DOCTOR_RAN, {"passed": True})


def test_plain_line_files_are_unchained_and_never_rewritten(tmp_path: Path) -> None:
    path = tmp_path / "audit.json"
    old = (
        '{"data": {}, "sandbox_id": "sb-1", "type": "sandbox.create"}\n'
        '{"data": {}, "sandbox_id": "sb-1", "type": "sandbox.down"}\n'
    )
    path.write_text(old, encoding="utf-8")
    result = audit.verify(path)
    assert not result.ok and not result.chained and result.count == 2
    with pytest.raises(audit.AuditError, match="move it aside"):
        audit.append(path, audit.DOCTOR_RAN, {"passed": True})
    assert path.read_text(encoding="utf-8") == old


def test_missing_file_verifies_as_empty(tmp_path: Path) -> None:
    result = audit.verify(tmp_path / "audit.json")
    assert result.ok and result.count == 0


def _append_many(path: str, worker: int, count: int) -> None:
    for index in range(count):
        audit.append(Path(path), audit.SANDBOX_EXECUTED, {"worker": worker, "index": index})


def test_concurrent_appends_keep_one_chain(tmp_path: Path) -> None:
    path = tmp_path / "audit.json"
    context = multiprocessing.get_context("fork")
    workers = [context.Process(target=_append_many, args=(str(path), n, 15)) for n in range(4)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(timeout=60)
        assert worker.exitcode == 0
    result = audit.verify(path)
    assert result.ok, result.reason
    assert result.count == 60
    seen = {(e["data"]["worker"], e["data"]["index"]) for e in document(path)["events"]}
    assert len(seen) == 60


def test_only_contract_event_names_are_accepted(tmp_path: Path) -> None:
    with pytest.raises(audit.AuditError, match="contract event"):
        audit.append(tmp_path / "audit.json", "sandbox.create", {})
    assert not (tmp_path / "audit.json").exists()


def test_secret_keys_are_refused_and_secret_values_redacted(tmp_path: Path) -> None:
    path = tmp_path / "audit.json"
    with pytest.raises(audit.AuditError, match="secret"):
        audit.append(path, audit.SANDBOX_EXECUTED, {"nested": {"Password": "x"}})
    audit.append(
        path,
        audit.SANDBOX_EXECUTED,
        {
            "command": [
                "sh",
                "-c",
                f"echo {PLANTED[0]}",
                f"API_TOKEN={PLANTED[1]}",
                f"--password={PLANTED[1]}",
                f"curl -H 'Authorization: Bearer {PLANTED[2]}' https://example.com",
                f"https://user:{PLANTED[1]}@example.com/x",
                PLANTED[3],
            ]
        },
    )
    raw = path.read_text(encoding="utf-8")
    for value in PLANTED:
        assert value not in raw
    command = document(path)["events"][0]["data"]["command"]
    assert command[:2] == ["sh", "-c"]
    assert command[3] == "API_TOKEN=[redacted]"
    assert command[6] == "https://user:[redacted]@example.com/x"
    assert audit.verify(path).ok


def test_build_event_names_exist_in_the_contract() -> None:
    allowed = set(EVENT_SCHEMA["$defs"]["action"]["enum"])
    assert audit.EVENTS <= allowed
    contract_build = {name for name in allowed if name.startswith("build.")}
    route_less = {event["name"] for event in SPEC["x-events"] if event["name"].startswith("build.")}
    assert route_less <= audit.EVENTS
    assert audit.EVENTS <= contract_build


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    shutil.copytree(REPO_ROOT / ".szejo", root / ".szejo", ignore=_no_local_audit)
    service = json.loads((REPO_ROOT / ".szejo" / "service.example.json").read_text())
    (root / ".szejo" / "service.json").write_text(json.dumps(service), encoding="utf-8")
    monkeypatch.chdir(root)
    return root


def _no_local_audit(directory: str, names: list[str]) -> list[str]:
    return [name for name in names if name.startswith("audit")]


def audit_actions(root: Path) -> list[str]:
    return [event["action"] for event in audit.read_events(root / ".szejo" / "audit.json")]


def record(sandbox_id: str, *, status: str = "running", minutes_idle: int = 0) -> Any:
    return sandbox_mod.SandboxRecord(
        id=sandbox_id,
        name=sandbox_mod.container_name(sandbox_id),
        role=sandbox_mod.ROLE_ACTIVE,
        state=sandbox_mod.SandboxState.RUNNING,
        status=status,
        image="busybox:1.37.0",
        touched_at=datetime.now(UTC) - timedelta(minutes=minutes_idle),
    )


@pytest.fixture
def fake_runner(repo: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    state: dict[str, Any] = {"records": [record("sb-fake01")]}

    def fake_docker(args: list[str], **_: Any) -> Any:
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="", stderr="")

    def fake_run(args: list[str], **_: Any) -> Any:
        return subprocess.CompletedProcess(args=args, returncode=0)

    monkeypatch.setattr(sandbox_mod, "_docker", fake_docker)
    monkeypatch.setattr(sandbox_mod, "_require_docker", lambda: None)
    monkeypatch.setattr(sandbox_mod, "_inspect_records", lambda *_a: list(state["records"]))
    monkeypatch.setattr(sandbox_mod, "_create_container", lambda *_a, **_k: None)
    monkeypatch.setattr(sandbox_mod, "refresh_touch", lambda *_a, **_k: None)
    monkeypatch.setattr(sandbox_mod, "_remove_proxy_and_network", lambda *_a: None)
    monkeypatch.setattr(sandbox_mod.subprocess, "run", fake_run)
    return state


@pytest.mark.parametrize(
    ("argv", "action"),
    [
        (["sandbox", "attach", "sb-fake01"], audit.SANDBOX_ATTACHED),
        (["sandbox", "interrupt", "sb-fake01"], audit.SANDBOX_INTERRUPTED),
        (["doctor"], audit.DOCTOR_RAN),
        (["discover"], audit.SERVICES_DISCOVERED),
        (["register", "example-api"], audit.SERVICE_REGISTERED),
    ],
)
def test_every_cli_path_emits_exactly_one_named_event(
    repo: Path,
    fake_runner: dict[str, Any],
    argv: list[str],
    action: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(argv) == 0, capsys.readouterr().err
    assert audit_actions(repo) == [action]
    assert audit.verify(repo / ".szejo" / "audit.json").ok
    log_validator().validate(document(repo / ".szejo" / "audit.json"))


def _docker_ready() -> bool:
    if shutil.which("docker") is None:
        return False
    return subprocess.run(["docker", "info"], capture_output=True, check=False).returncode == 0


@pytest.fixture
def real_sandboxes(repo: Path) -> Any:
    if not _docker_ready():
        pytest.fail("needs a running Docker; run scripts/cloud-setup first")
    spec = json.loads((repo / ".szejo" / "sandbox.example.json").read_text(encoding="utf-8"))
    spec["pool"] = {"size": 1}
    spec["audit_log"] = ".szejo/audit.json"
    (repo / ".szejo" / "sandbox.json").write_text(json.dumps(spec), encoding="utf-8")
    try:
        yield repo
    finally:
        main(["sandbox", "down"])


def test_real_sandbox_commands_each_write_one_event_and_no_secret(
    real_sandboxes: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    repo = real_sandboxes
    seen: list[str] = []

    def step(argv: list[str], action: str, times: int = 1) -> str:
        assert main(argv) == 0, capfd.readouterr().err
        seen.extend([action] * times)
        assert audit_actions(repo) == seen
        return capfd.readouterr().out

    created = step(["sandbox", "create"], audit.SANDBOX_CREATED).strip()
    assert re.fullmatch(r"sb-[0-9a-f]{12}", created), created
    assert created in step(["sandbox", "ls"], audit.SANDBOX_LISTED)
    secret_env = f"DB_PASSWORD={PLANTED[1]}"
    printed = step(
        ["sandbox", "exec", created, "--", "env", secret_env, "echo", PLANTED[0]],
        audit.SANDBOX_EXECUTED,
    )
    assert PLANTED[0] in printed
    step(["sandbox", "pool", "fill"], audit.SANDBOX_POOL_FILLED)
    step(["sandbox", "down", created], audit.SANDBOX_REMOVED)
    step(["sandbox", "down", "sb-gone99"], audit.SANDBOX_REMOVED)
    step(["sandbox", "reap", "--idle-minutes", "0"], audit.SANDBOX_REAPED)
    raw = (repo / ".szejo" / "audit.json").read_text(encoding="utf-8")
    for value in PLANTED[:2]:
        assert value not in raw
    assert audit.verify(repo / ".szejo" / "audit.json").ok
    log_validator().validate(document(repo / ".szejo" / "audit.json"))
    left = subprocess.run(
        ["docker", "ps", "-q", "--filter", f"name={sandbox_mod.container_name(created)}"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()
    assert left == ""


def test_doctor_failure_is_audited_too(repo: Path) -> None:
    (repo / ".szejo" / "sandbox.json").write_text('{"version": 1}', encoding="utf-8")
    assert run_doctor(find_szejo_paths(repo)) == 1
    events = audit.read_events(repo / ".szejo" / "audit.json")
    assert [(e["action"], e["data"]["passed"]) for e in events] == [(audit.DOCTOR_RAN, False)]


def test_discover_and_register_write_one_event_each_run(repo: Path) -> None:
    paths = find_szejo_paths(repo)
    assert discover_clients(paths) == 0
    assert discover_clients(paths) == 0
    assert register_client("example-api", paths) == 0
    events = audit.read_events(repo / ".szejo" / "audit.json")
    assert [e["action"] for e in events] == [
        audit.SERVICES_DISCOVERED,
        audit.SERVICES_DISCOVERED,
        audit.SERVICE_REGISTERED,
    ]
    assert events[1]["data"]["updated"] == 0
    assert events[2]["data"] == {"service_id": "example-api", "changed": False}


def test_legacy_file_stops_sandbox_commands_loudly(
    repo: Path, fake_runner: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    legacy = repo / ".szejo" / "audit.json"
    legacy.write_text('{"type": "sandbox.create"}\n', encoding="utf-8")
    assert main(["sandbox", "ls"]) == 1
    assert "move it aside" in capsys.readouterr().err
    assert legacy.read_text(encoding="utf-8") == '{"type": "sandbox.create"}\n'


def test_audit_verify_and_tail_cli(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = repo / ".szejo" / "audit.json"
    for index in range(3):
        audit.append(path, audit.DOCTOR_RAN, {"passed": True, "run": index})
    capsys.readouterr()
    assert main(["audit", "verify"]) == 0
    assert "3 events, chain intact" in capsys.readouterr().out
    assert main(["audit", "tail", "-n", "2"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert [json.loads(line)["sequence"] for line in lines] == [2, 3]
    log = document(path)
    log["events"][1]["data"]["run"] = 9
    path.write_text(json.dumps(log), encoding="utf-8")
    assert main(["audit", "verify"]) == 1
    assert "broken at event 2 of 3" in capsys.readouterr().err
    path.write_text('{"type": "old"}\n', encoding="utf-8")
    assert main(["audit", "verify", "--path", str(path)]) == 1
    assert "unchained" in capsys.readouterr().err
