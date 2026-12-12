from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import sys
import tempfile
import uuid
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from szejo.discovery import SzejoDiscoveryError, find_szejo_paths

SOURCE = "build"
DEFAULT_PATH = ".szejo/audit.json"
FIELDS = (
    "sequence",
    "event_id",
    "recorded_at",
    "source",
    "action",
    "data",
    "previous_hash",
    "hash",
)
SOURCES = frozenset({"mainframe", "vault", "mcp", "bot", "build", "atlas"})
SECRET_KEYS = frozenset({"password", "secret", "token", "credential", "private_key"})
REDACTED = "[redacted]"

SANDBOX_CREATED = "build.sandbox.created"
SANDBOX_LISTED = "build.sandbox.listed"
SANDBOX_EXECUTED = "build.sandbox.executed"
SANDBOX_REMOVED = "build.sandbox.removed"
SANDBOX_ATTACHED = "build.sandbox.attached"
SANDBOX_INTERRUPTED = "build.sandbox.interrupted"
SANDBOX_REAPED = "build.sandbox.reaped"
SANDBOX_POOL_FILLED = "build.sandbox.pool_filled"
EGRESS_ALLOWED = "build.sandbox.egress.allowed"
EGRESS_DENIED = "build.sandbox.egress.denied"
DOCTOR_RAN = "build.doctor.ran"
APPS_LISTED = "build.apps.listed"
SERVICES_DISCOVERED = "build.services.discovered"
SERVICE_REGISTERED = "build.service.registered"
AUTH_DENIED = "build.auth.denied"
REQUEST_REJECTED = "build.request.rejected"
DEPLOY_PROPOSED = "build.deploy.proposed"
DEPLOY_READ = "build.deploy.read"
DEPLOY_BLOCKED = "build.deploy.blocked"
DEPLOY_APPROVED = "build.deploy.approved"
DEPLOY_REJECTED = "build.deploy.rejected"
DEPLOY_APPLIED = "build.deploy.applied"
RELEASE_SIGNED = "build.release.signed"
RELEASE_HEALTHY = "build.release.healthy"
RELEASE_ROLLED_BACK = "build.release.rolled_back"

EVENTS = frozenset(
    {
        SANDBOX_CREATED,
        SANDBOX_LISTED,
        SANDBOX_EXECUTED,
        SANDBOX_REMOVED,
        SANDBOX_ATTACHED,
        SANDBOX_INTERRUPTED,
        SANDBOX_REAPED,
        SANDBOX_POOL_FILLED,
        EGRESS_ALLOWED,
        EGRESS_DENIED,
        DOCTOR_RAN,
        APPS_LISTED,
        SERVICES_DISCOVERED,
        SERVICE_REGISTERED,
        AUTH_DENIED,
        REQUEST_REJECTED,
        DEPLOY_PROPOSED,
        DEPLOY_READ,
        DEPLOY_BLOCKED,
        DEPLOY_APPROVED,
        DEPLOY_REJECTED,
        DEPLOY_APPLIED,
        RELEASE_SIGNED,
        RELEASE_HEALTHY,
        RELEASE_ROLLED_BACK,
    }
)

SECRET_VALUE_PATTERNS = (
    re.compile(r"AGE-SECRET-KEY-1[0-9A-Z]+"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bszk_[a-z0-9]{8}_[A-Za-z0-9_-]{20,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    re.compile(r"\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{20,}"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
)
SECRET_ASSIGNMENT = re.compile(
    r"(?i)^(-{0,2}[a-z0-9_.-]*(?:password|passwd|secret|token|credential|private_key|api_key|apikey)[a-z0-9_.-]*[=:])(.+)$"
)
SECRET_URL_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://[^/\s:@]+:)[^/\s@]+(@)")


class AuditError(Exception):
    pass


@dataclass
class Call:
    actor: Mapping[str, Any] | None = None
    events: list[dict[str, Any]] = field(default_factory=list)

    def first(self, action: str) -> dict[str, Any] | None:
        return next((event for event in self.events if event["action"] == action), None)


_CALL: ContextVar[Call | None] = ContextVar("szejo_audit_call", default=None)


@contextmanager
def recording(actor: Mapping[str, Any] | None = None) -> Iterator[Call]:
    call = Call(actor=dict(actor) if actor else None)
    token = _CALL.set(call)
    try:
        yield call
    finally:
        _CALL.reset(token)


@dataclass(frozen=True)
class Verification:
    ok: bool
    count: int
    chained: bool
    first_break: int | None = None
    reason: str | None = None


def resolve_path(root: Path) -> Path:
    configured = DEFAULT_PATH
    for name in ("sandbox.json", "sandbox.example.json"):
        candidate = root / ".szejo" / name
        if candidate.is_file():
            try:
                raw = json.loads(candidate.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                break
            if isinstance(raw, dict) and isinstance(raw.get("audit_log"), str):
                configured = raw["audit_log"]
            break
    path = Path(configured)
    return path if path.is_absolute() else root / path


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: redact(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [redact(item) for item in value]
    if isinstance(value, str):
        return _redact_text(value)
    return value


def _redact_text(text: str) -> str:
    assignment = SECRET_ASSIGNMENT.match(text)
    if assignment:
        return assignment.group(1) + REDACTED
    text = SECRET_URL_USERINFO.sub(lambda m: m.group(1) + REDACTED + m.group(2), text)
    for pattern in SECRET_VALUE_PATTERNS:
        text = pattern.sub(REDACTED, text)
    return text


def append(path: Path, action: str, data: Mapping[str, Any] | None = None) -> dict[str, Any]:
    if action not in EVENTS:
        raise AuditError(f"audit: {action!r} is not a contract event name")
    call = _CALL.get()
    merged = dict(data or {})
    if call is not None and call.actor:
        merged["actor"] = dict(call.actor)
    payload = redact(merged)
    _validate_payload(payload)
    path.parent.mkdir(parents=True, exist_ok=True)
    with _lock(path, fcntl.LOCK_EX):
        events = _load_chain(path)
        problem = _first_break(events)
        if problem is not None:
            raise AuditError(f"audit: {path} is broken at event {problem[0]}: {problem[1]}")
        body = {
            "sequence": len(events) + 1,
            "event_id": str(uuid.uuid4()),
            "recorded_at": datetime.now(UTC).isoformat(),
            "source": SOURCE,
            "action": action,
            "data": payload,
            "previous_hash": events[-1]["hash"] if events else None,
        }
        event = {**body, "hash": event_hash(body)}
        _atomic_write(path, {"version": 1, "events": [*events, event]})
    if call is not None:
        call.events.append(event)
    return event


def verify(path: Path) -> Verification:
    if not path.exists():
        return Verification(ok=True, count=0, chained=True)
    with _lock(path, fcntl.LOCK_SH):
        text = path.read_text(encoding="utf-8")
    if _is_plain_lines(text):
        lines = sum(1 for line in text.splitlines() if line.strip())
        return Verification(
            ok=False,
            count=lines,
            chained=False,
            first_break=1,
            reason="plain JSON lines, not a hash chain (written before the shared rule)",
        )
    try:
        events = _parse_document(text)
    except AuditError as exc:
        return Verification(ok=False, count=0, chained=False, first_break=1, reason=str(exc))
    problem = _first_break(events)
    if problem is None:
        return Verification(ok=True, count=len(events), chained=True)
    return Verification(
        ok=False,
        count=len(events),
        chained=True,
        first_break=problem[0],
        reason=problem[1],
    )


def read_events(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    with _lock(path, fcntl.LOCK_SH):
        return _load_chain(path)


def tail(path: Path, count: int = 10) -> list[dict[str, Any]]:
    if count < 1:
        return []
    return read_events(path)[-count:]


def event_hash(body: Mapping[str, Any]) -> str:
    encoded = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _load_chain(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    text = path.read_text(encoding="utf-8")
    if _is_plain_lines(text):
        raise AuditError(
            f"audit: {path} holds plain JSON lines from before the hash chain; "
            "move it aside (for example to audit.legacy.jsonl) and run again"
        )
    return _parse_document(text)


def _is_plain_lines(text: str) -> bool:
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        return False
    try:
        whole = json.loads(text)
    except json.JSONDecodeError:
        whole = None
    if isinstance(whole, dict) and "events" in whole:
        return False
    try:
        return all(isinstance(json.loads(line), dict) for line in lines)
    except json.JSONDecodeError:
        return False


def _parse_document(text: str) -> list[dict[str, Any]]:
    if not text.strip():
        return []
    try:
        log = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AuditError("audit log is not valid JSON") from exc
    if not isinstance(log, dict) or log.get("version") != 1:
        raise AuditError("audit log has an unsupported format")
    if not isinstance(log.get("events"), list):
        raise AuditError("audit log has an unsupported format")
    return log["events"]


def _first_break(events: list[Any]) -> tuple[int, str] | None:
    previous_hash = None
    for sequence, event in enumerate(events, start=1):
        if not isinstance(event, dict) or set(event) != set(FIELDS):
            return sequence, "fields are invalid"
        if event["sequence"] != sequence:
            return sequence, "sequence is out of order"
        if event["previous_hash"] != previous_hash:
            return sequence, "previous_hash does not match the event before"
        if event["source"] not in SOURCES or not isinstance(event["data"], dict):
            return sequence, "source or data is invalid"
        try:
            _validate_payload(event["data"])
        except AuditError:
            return sequence, "data has a secret field"
        body = {key: value for key, value in event.items() if key != "hash"}
        if event["hash"] != event_hash(body):
            return sequence, "hash does not match"
        previous_hash = event["hash"]
    return None


def _validate_payload(value: Any) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).lower() in SECRET_KEYS:
                raise AuditError("audit data must not contain secret fields")
            _validate_payload(item)
    elif isinstance(value, list):
        for item in value:
            _validate_payload(item)
    else:
        try:
            json.dumps(value)
        except TypeError as exc:
            raise AuditError("audit data must be JSON serializable") from exc


@contextmanager
def _lock(path: Path, mode: int) -> Iterator[None]:
    lock_path = path.with_suffix(f"{path.suffix}.lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+") as handle:
        fcntl.flock(handle.fileno(), mode)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _atomic_write(path: Path, content: Mapping[str, Any]) -> None:
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(content, handle, sort_keys=True, separators=(",", ":"))
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_path, path)
        directory = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary_path.unlink(missing_ok=True)


def _target(path: str | None) -> Path:
    if path:
        return Path(path)
    return resolve_path(find_szejo_paths().root)


def cmd_verify(path: str | None = None) -> int:
    try:
        target = _target(path)
    except SzejoDiscoveryError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    result = verify(target)
    if result.ok:
        print(f"audit: ok, {result.count} events, chain intact ({target})")
        return 0
    if not result.chained:
        print(f"audit: unchained: {target}: {result.reason}", file=sys.stderr)
        return 1
    print(
        f"audit: broken at event {result.first_break} of {result.count}: "
        f"{result.reason} ({target})",
        file=sys.stderr,
    )
    return 1


def cmd_tail(count: int = 10, path: str | None = None) -> int:
    try:
        events = tail(_target(path), count)
    except (SzejoDiscoveryError, AuditError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    for event in events:
        print(json.dumps(event, sort_keys=True, separators=(",", ":")))
    return 0
