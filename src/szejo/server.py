from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import sys
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from szejo import audit, clients, console, doctor, gate, previews, release, release_key, sandbox
from szejo.auth import AuthError, Identity, Verifier, bearer_token, require_scope
from szejo.discovery import SzejoDiscoveryError, SzejoPaths
from szejo.hostconfig import HostConfigError
from szejo.schemautil import ContractError

SERVED = (
    "buildHealth",
    "buildAppsList",
    "buildDoctor",
    "buildServicesList",
    "buildServiceRegister",
    "buildSandboxCreate",
    "buildSandboxList",
    "buildSandboxExec",
    "buildSandboxRemove",
    "buildDeployApprove",
    "buildDeployReject",
    "buildDeployApply",
    "buildDeployRollback",
)
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8470
DEFAULT_EXEC_TIMEOUT = 60
MAX_BODY = 64 * 1024
EXEC_OUTPUT_LIMIT = 1024 * 1024
OPENAPI_REF = "urn:szejo:openapi"
PARAM = re.compile(r"\{([a-z_]+)\}")
CONSOLE_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".woff2": "font/woff2",
    ".txt": "text/plain; charset=utf-8",
}
PREFLIGHT_SECONDS = 600
CONSOLE_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
    "connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; "
    "frame-ancestors 'none'"
)


class Rejected(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code


@dataclass(frozen=True)
class Route:
    method: str
    template: str
    pattern: re.Pattern[str]
    operation_id: str
    event: str
    sink: str
    scope: str | None
    token_use: str
    body_schema: str | None


@dataclass(frozen=True)
class Settings:
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    exec_timeout: int = DEFAULT_EXEC_TIMEOUT
    console_origin: str | None = None


@dataclass
class Request:
    route: Route
    params: dict[str, str]
    body: Any
    identity: Identity


def console_files(root: Path) -> dict[str, Path]:
    if not root.is_dir():
        return {}
    files = {
        "/" + path.relative_to(root).as_posix(): path
        for path in sorted(root.rglob("*"))
        if path.is_file() and path.suffix in CONSOLE_TYPES
    }
    if "/index.html" in files:
        files["/"] = files.pop("/index.html")
    return files


def api_dir() -> Path:
    override = os.environ.get("SZEJO_API_DIR")
    if override:
        return Path(override)
    return Path(__file__).resolve().parents[2] / "api"


@cache
def load_contract() -> dict[str, Any]:
    path = api_dir() / "openapi.json"
    if not path.is_file():
        raise ContractError(f"missing contract: {path} (set SZEJO_API_DIR)")
    return json.loads(path.read_text(encoding="utf-8"))


def _body_schema(operation: dict[str, Any]) -> str | None:
    body = operation.get("requestBody")
    if not body:
        return None
    ref = body["content"]["application/json"]["schema"]["$ref"]
    return ref.rsplit("/", 1)[-1]


def load_routes(contract: dict[str, Any]) -> list[Route]:
    routes: list[Route] = []
    for template, item in contract["paths"].items():
        for method, operation in item.items():
            if operation.get("operationId") not in SERVED:
                continue
            scopes = [scope for entry in operation.get("security", []) for scope in entry.values()]
            flat = [scope for group in scopes for scope in group]
            routes.append(
                Route(
                    method=method.upper(),
                    template=template,
                    pattern=re.compile(
                        "^" + PARAM.sub(lambda m: f"(?P<{m.group(1)}>[^/]+)", template) + "$"
                    ),
                    operation_id=operation["operationId"],
                    event=operation["x-audit-event"],
                    sink=operation.get("x-audit-sink", "chain"),
                    scope=flat[0] if flat else None,
                    token_use=operation.get("x-token-use", "any"),
                    body_schema=_body_schema(operation),
                )
            )
    missing = set(SERVED) - {route.operation_id for route in routes}
    if missing:
        raise ContractError(f"contract does not define {sorted(missing)}")
    return routes


@cache
def contract_validator(schema_name: str) -> Any:
    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource
    from referencing.jsonschema import DRAFT202012

    resource = Resource.from_contents(load_contract(), default_specification=DRAFT202012)
    registry = Registry().with_resource(OPENAPI_REF, resource)
    return Draft202012Validator(
        {"$ref": f"{OPENAPI_REF}#/components/schemas/{schema_name}"}, registry=registry
    )


def validate_body(schema_name: str, body: Any) -> None:
    errors = sorted(contract_validator(schema_name).iter_errors(body), key=lambda e: list(e.path))
    if errors:
        error = errors[0]
        where = "body" + "".join(f"[{part!r}]" for part in error.path)
        detail = error.validator
        if error.validator == "additionalProperties":
            extra = sorted(set(error.instance) - set(error.schema.get("properties", {})))
            detail = "unknown field " + ", ".join(repr(name) for name in extra)
        raise Rejected(422, "invalid_body", f"{where}: {detail}")


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def load_settings(paths: SzejoPaths) -> Settings:
    from szejo.schemautil import validate_instance

    path = paths.config_path("daemon")
    source = path if path.is_file() else paths.example_path("daemon")
    if not source.is_file():
        return Settings()
    raw = json.loads(source.read_text(encoding="utf-8"))
    errors = validate_instance(raw, "daemon.schema.json", paths=paths)
    if errors:
        raise ContractError(f"{source} does not match daemon.schema.json")
    return Settings(
        host=raw["host"],
        port=raw["port"],
        exec_timeout=raw.get("exec_timeout_seconds", DEFAULT_EXEC_TIMEOUT),
        console_origin=raw.get("console_origin"),
    )


def _sandbox_id(params: dict[str, str]) -> str:
    sandbox_id = params["id"]
    if not sandbox.ID_PATTERN.match(sandbox_id):
        raise Rejected(404, "not_found", "unknown sandbox")
    return sandbox_id


PROFILE_FIELDS = ("image", "user", "workdir", "idle_minutes")


def check_profile(body: dict[str, Any], profile: sandbox.SandboxSpec) -> None:
    for name in PROFILE_FIELDS:
        if name in body and body[name] != getattr(profile, name):
            raise Rejected(422, "profile_mismatch", f"{name} is fixed by the server profile")
    if body.get("network", sandbox.NETWORK_NONE) != sandbox.NETWORK_NONE:
        raise Rejected(422, "profile_mismatch", "network must be none")
    if body.get("egress_allowlist"):
        raise Rejected(422, "profile_mismatch", "egress_allowlist must be empty")
    if body.get("secret_refs"):
        raise Rejected(422, "profile_mismatch", "sandboxes get no secrets")


class Service:
    def __init__(
        self,
        paths: SzejoPaths,
        verifier: Verifier,
        settings: Settings,
        runner: gate.ComposeRunner | None = None,
        health: release.Health | None = None,
    ) -> None:
        self.health = health or release.HttpHealth()
        self.paths = paths
        self.runner = runner or gate.DockerCompose()
        self.verifier = verifier
        self.settings = settings
        self.routes = load_routes(load_contract())
        self.console = console_files(Path(__file__).resolve().parents[2] / "ui")
        self.probe: console.Probe = previews.probe
        self.handlers: dict[str, Callable[[Request], tuple[int, Any]]] = {
            "buildAppsList": self.apps_list,
            "buildDoctor": self.doctor,
            "buildServicesList": self.services,
            "buildServiceRegister": self.register,
            "buildSandboxCreate": self.sandbox_create,
            "buildSandboxList": self.sandbox_list,
            "buildSandboxExec": self.sandbox_exec,
            "buildSandboxRemove": self.sandbox_remove,
            "buildDeployApprove": self.deploy_approve,
            "buildDeployReject": self.deploy_reject,
            "buildDeployApply": self.deploy_apply,
            "buildDeployRollback": self.deploy_rollback,
        }

    @property
    def audit_path(self) -> Path:
        return audit.resolve_path(self.paths.root)

    def match(self, method: str, path: str) -> tuple[Route | None, dict[str, str], bool]:
        known_path = False
        for route in self.routes:
            found = route.pattern.match(path)
            if found is None:
                continue
            known_path = True
            if route.method == method:
                return route, found.groupdict(), True
        return None, {}, known_path

    def apps_list(self, _: Request) -> tuple[int, Any]:
        result = console.app_list(self.paths, self.probe)
        audit.append(self.audit_path, audit.APPS_LISTED, {"apps": len(result["apps"])})
        return 200, result

    def doctor(self, _: Request) -> tuple[int, Any]:
        return 200, doctor.doctor_report(self.paths)

    def services(self, _: Request) -> tuple[int, Any]:
        written = clients.discover(self.paths)
        return 200, [
            {"id": item.client.id, "registered": item.client.status == "present"}
            for item in written
        ]

    def register(self, request: Request) -> tuple[int, Any]:
        try:
            item = clients.register(self.paths, request.params["id"])
        except clients.ServiceNotFound:
            raise Rejected(404, "not_found", "unknown service") from None
        return 200, {"id": item.client.id, "registered": True}

    def _spec(self) -> sandbox.SandboxSpec:
        spec, _ = sandbox.load_sandbox_spec(self.paths)
        return spec

    def sandbox_create(self, request: Request) -> tuple[int, Any]:
        profile = sandbox.atlas_profile(self._spec())
        check_profile(request.body, profile)
        sandbox_id = sandbox.sandbox_create(profile, self.paths, sandbox.new_sandbox_id())
        return 201, {"id": sandbox_id, "status": "running", "network": profile.network}

    def sandbox_list(self, _: Request) -> tuple[int, Any]:
        records = sandbox.sandbox_records(self._spec(), self.paths)
        return 200, [{"id": record.id, "status": record.state.value} for record in records]

    def sandbox_exec(self, request: Request) -> tuple[int, Any]:
        sandbox_id = _sandbox_id(request.params)
        spec = sandbox.atlas_profile(self._spec())
        try:
            result = sandbox.sandbox_exec_capture(
                spec,
                self.paths,
                sandbox_id,
                list(request.body["argv"]),
                timeout=self.settings.exec_timeout,
                limit=EXEC_OUTPUT_LIMIT,
            )
        except sandbox.SandboxNotFound:
            raise Rejected(404, "not_found", "unknown sandbox") from None
        stderr = result.stderr
        if result.timed_out:
            stderr += f"\nszejod: timed out after {self.settings.exec_timeout}s"
        return 200, {"exit_code": result.exit_code, "stdout": result.stdout, "stderr": stderr}

    def sandbox_remove(self, request: Request) -> tuple[int, Any]:
        sandbox_id = _sandbox_id(request.params)
        spec = self._spec()
        if sandbox.find_record(self.paths, spec, sandbox_id) is None:
            raise Rejected(404, "not_found", "unknown sandbox")
        sandbox.sandbox_down(spec, self.paths, sandbox_id)
        return 204, None

    def deploy_approve(self, request: Request) -> tuple[int, Any]:
        return 200, gate.approve(self.paths, request.params["id"], request.body, request.identity)

    def deploy_reject(self, request: Request) -> tuple[int, Any]:
        return 200, gate.reject(self.paths, request.params["id"], request.body, request.identity)

    def deploy_apply(self, request: Request) -> tuple[int, Any]:
        return 200, gate.apply(self.paths, request.params["id"], self.runner, self.health)

    def deploy_rollback(self, request: Request) -> tuple[int, Any]:
        return 200, gate.rollback(self.paths, request.params["id"], self.runner)


def _actor(identity: Identity) -> dict[str, Any]:
    return {
        "subject": identity.subject,
        "org": identity.org,
        "token_use": identity.token_use,
        "jti": identity.jti,
    }


def _error(code: str, message: str) -> dict[str, Any]:
    return {"error": {"code": code, "message": message}}


def log_line(event: str, data: dict[str, Any]) -> str:
    event_id = str(uuid.uuid4())
    record = {
        "event_id": event_id,
        "recorded_at": datetime.now(UTC).isoformat(),
        "source": audit.SOURCE,
        "action": event,
        "data": data,
    }
    print(json.dumps(record, sort_keys=True), file=sys.stderr, flush=True)
    return event_id


class Handler(BaseHTTPRequestHandler):
    server_version = "szejod"
    sys_version = ""
    timeout = 30
    service: Service

    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:
        self._dispatch()

    def do_POST(self) -> None:
        self._dispatch()

    def do_DELETE(self) -> None:
        self._dispatch()

    def do_PUT(self) -> None:
        self._dispatch()

    def do_PATCH(self) -> None:
        self._dispatch()

    def do_OPTIONS(self) -> None:
        self._dispatch()

    def do_HEAD(self) -> None:
        self._dispatch()

    def _send(self, status: int, payload: Any, event_id: str) -> None:
        body = b"" if payload is None else json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("X-Szejo-Audit-Event", event_id)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if self.command == "GET" and self._console_origin():
            self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
            self.send_header("Vary", "Origin")
        if status == 401:
            self.send_header("WWW-Authenticate", 'Bearer realm="szejo"')
        if payload is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)

    def _send_file(self, path: Path) -> None:
        body = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", CONSOLE_TYPES[path.suffix])
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Content-Security-Policy", CONSOLE_POLICY)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _append(self, action: str, data: dict[str, Any]) -> str:
        return str(audit.append(self.service.audit_path, action, data)["event_id"])

    def _reject(self, status: int, code: str, message: str, data: dict[str, Any]) -> None:
        event_id = self._append(audit.REQUEST_REJECTED, {**data, "status": status, "code": code})
        self._send(status, _error(code, message), event_id)

    def _read_body(self, route: Route) -> Any:
        if route.body_schema is None:
            return None
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            raise Rejected(400, "invalid_body", "chunked bodies are not accepted")
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            raise Rejected(400, "invalid_body", "bad Content-Length") from None
        if length < 0 or length > MAX_BODY:
            raise Rejected(400, "invalid_body", f"body must be at most {MAX_BODY} bytes")
        raw = self.rfile.read(length)
        try:
            body = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise Rejected(400, "invalid_body", "body is not JSON") from None
        if not isinstance(body, dict):
            raise Rejected(400, "invalid_body", "body must be a JSON object")
        validate_body(route.body_schema, body)
        return body

    def _dispatch(self) -> None:
        try:
            self._serve()
        except audit.AuditError as exc:
            print(f"szejod: audit failed, nothing served: {exc}", file=sys.stderr, flush=True)
            self.send_error(500)
        except Exception as exc:
            print(f"szejod: internal error: {exc!r}", file=sys.stderr, flush=True)
            try:
                self._reject(500, "internal", "internal error; see szejod log", {})
            except Exception:
                self.send_error(500)

    def _console_origin(self) -> bool:
        origin = self.service.settings.console_origin
        return origin is not None and self.headers.get("Origin") == origin

    def _preflight(self, path: str) -> bool:
        if self.command != "OPTIONS" or not self._console_origin():
            return False
        if self.headers.get("Access-Control-Request-Method") != "GET":
            return False
        route, _, _ = self.service.match("GET", path)
        if route is None:
            return False
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
        self.send_header("Access-Control-Allow-Methods", "GET")
        self.send_header("Access-Control-Allow-Headers", "Authorization")
        self.send_header("Access-Control-Max-Age", str(PREFLIGHT_SECONDS))
        if self.headers.get("Access-Control-Request-Private-Network") == "true":
            self.send_header("Access-Control-Allow-Private-Network", "true")
        self.send_header("Vary", "Origin")
        self.send_header("Content-Length", "0")
        self.end_headers()
        return True

    def _serve(self) -> None:
        path = urlsplit(self.path).path
        if self._preflight(path):
            return
        if self.command in ("GET", "HEAD") and path in self.service.console:
            self._send_file(self.service.console[path])
            return
        route, params, known_path = self.service.match(self.command, path)
        if route is None:
            status, code = (405, "method_not_allowed") if known_path else (404, "not_found")
            self._reject(status, code, "no such route", {"method": self.command})
            return
        base = {"operation_id": route.operation_id}
        if route.scope is None:
            event_id = log_line(route.event, base)
            self._send(200, {"status": "ok"}, event_id)
            return
        identity: Identity | None = None
        try:
            identity = self.service.verifier.verify(bearer_token(dict(self.headers.items())))
            require_scope(identity, route.scope, route.token_use)
        except AuthError as exc:
            data = {**base, "status": exc.status, "code": exc.code}
            if identity is not None:
                data["actor"] = _actor(identity)
            event_id = self._append(audit.AUTH_DENIED, data)
            self._send(exc.status, _error(exc.code, str(exc)), event_id)
            return
        with audit.recording(_actor(identity)) as call:
            try:
                body = self._read_body(route)
                handler = self.service.handlers[route.operation_id]
                status, payload = handler(Request(route, params, body, identity))
            except Rejected as exc:
                self._reject(exc.status, exc.code, str(exc), base)
                return
            except gate.GateError as exc:
                if exc.event_id is None:
                    self._reject(exc.status, exc.code, str(exc), base)
                else:
                    self._send(exc.status, _error(exc.code, str(exc)), exc.event_id)
                return
            except (
                sandbox.SandboxError,
                SzejoDiscoveryError,
                clients.ClientsError,
                ContractError,
                HostConfigError,
                release_key.ReleaseKeyError,
            ) as exc:
                print(f"szejod: {route.operation_id} failed: {exc}", file=sys.stderr, flush=True)
                if call.first(route.event) is None:
                    self._reject(500, "runtime_failed", "the call failed; see szejod log", base)
                    return
                status, payload = 500, _error("runtime_failed", "the call failed; see szejod log")
            event = call.first(route.event)
            if event is None:
                self._reject(500, "not_audited", "the call wrote no audit event", base)
                return
            self._send(status, payload, str(event["event_id"]))


class Server(ThreadingHTTPServer):
    daemon_threads = False
    block_on_close = True
    allow_reuse_address = True


class Server6(Server):
    address_family = socket.AF_INET6


def make_server(service: Service, host: str, port: int, *, allow_non_loopback: bool) -> Server:
    if not allow_non_loopback and not is_loopback(host):
        raise ValueError(
            f"refusing to bind {host}: pass --allow-non-loopback to listen beyond loopback"
        )
    handler = type("BoundHandler", (Handler,), {"service": service})
    server_class = Server6 if ":" in host else Server
    return server_class((host, port), handler)
