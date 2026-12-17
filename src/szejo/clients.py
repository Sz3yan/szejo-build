from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from szejo import audit
from szejo.discovery import SzejoPaths, find_szejo_paths
from szejo.egress import EgressError, EgressRule, parse_egress_allowlist
from szejo.schemautil import (
    ContractError,
    atomic_write_text,
    dumps_json,
    format_validation_error,
    validate_instance,
)
from szejo.vault_ref import Resolver, Secret, VaultRef, VaultRefError, parse_ref, resolve_all

CLIENTS_DIR = Path("network") / "clients"
CLIENT_SCHEMA = "client.schema.json"
SERVICE_SCHEMA = "service.schema.json"
Exposure = Literal["tailnet", "public"]
ClientStatus = Literal["present", "missing"]
PublicApproval = Literal["pending", "approved"]
SECRET_NAME = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
COMPOSE_SERVICE = re.compile(r"[a-z0-9][a-z0-9_.-]{0,62}")


class ClientsError(Exception):
    pass


class ServiceNotFound(ClientsError):
    pass


@dataclass(frozen=True)
class Route:
    prefix: str


@dataclass(frozen=True)
class ServiceEntry:
    id: str
    address: str
    port: int
    exposure: Exposure
    routes: tuple[Route, ...]
    egress_allowlist: tuple[EgressRule, ...]
    secrets: tuple[tuple[str, VaultRef], ...] = ()
    compose_service: str | None = None


@dataclass(frozen=True)
class ServiceDocument:
    version: int
    services: tuple[ServiceEntry, ...]

    def by_id(self) -> dict[str, ServiceEntry]:
        return {service.id: service for service in self.services}


@dataclass(frozen=True)
class NetworkClient:
    version: int
    id: str
    address: str
    port: int
    exposure: Exposure
    status: ClientStatus
    routes: tuple[Route, ...]
    egress_allowlist: tuple[EgressRule, ...]
    public_approval: PublicApproval | None = None
    secrets: tuple[tuple[str, VaultRef], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "address": self.address,
            "egress_allowlist": [
                {
                    "domain": rule.domain,
                    "https_connect": rule.https_connect,
                    "methods": list(rule.methods),
                    "paths": list(rule.paths),
                }
                for rule in self.egress_allowlist
            ],
            "exposure": self.exposure,
            "id": self.id,
            "port": self.port,
            "routes": [{"prefix": route.prefix} for route in self.routes],
            "status": self.status,
            "version": self.version,
        }
        if self.public_approval is not None:
            data["public_approval"] = self.public_approval
        if self.secrets:
            data["secrets"] = {name: str(ref) for name, ref in self.secrets}
        return data


def clients_dir(paths: SzejoPaths) -> Path:
    return paths.root / CLIENTS_DIR


def client_path(paths: SzejoPaths, client_id: str) -> Path:
    return clients_dir(paths) / f"{client_id}.json"


def _parse_routes(raw: Any, path: str) -> tuple[Route, ...]:
    if not isinstance(raw, list) or not raw:
        raise ClientsError(f"{path} must be a non-empty list")
    routes: list[Route] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, dict):
            raise ClientsError(f"{path}[{idx}] must be an object")
        prefix = item.get("prefix")
        if not isinstance(prefix, str) or not prefix:
            raise ClientsError(f"{path}[{idx}].prefix must be a non-empty string")
        routes.append(Route(prefix=prefix))
    routes.sort(key=lambda route: route.prefix)
    return tuple(routes)


def parse_secret_refs(raw: Any, path: str) -> tuple[tuple[str, VaultRef], ...]:
    if raw is None:
        return ()
    if not isinstance(raw, dict):
        raise ClientsError(f"{path} must map names to vault:// references")
    refs: list[tuple[str, VaultRef]] = []
    for name, value in raw.items():
        if not isinstance(name, str) or not SECRET_NAME.fullmatch(name):
            raise ClientsError(f"{path}: secret names are UPPER_SNAKE_CASE")
        try:
            refs.append((name, parse_ref(value)))
        except VaultRefError:
            raise ClientsError(
                f"{path}.{name} must be a vault://service/name#vN reference, never a value"
            ) from None
    return tuple(sorted(refs))


def resolve_client_secrets(
    client: NetworkClient, resolver: Resolver, token: str
) -> dict[str, Secret]:
    return resolve_all(dict(client.secrets), resolver, token)


def _parse_exposure(raw: Any, path: str) -> Exposure:
    if raw not in ("tailnet", "public"):
        raise ClientsError(f"{path} must be 'tailnet' or 'public'")
    return raw


def parse_service_entry(raw: dict[str, Any], path: str) -> ServiceEntry:
    service_id = raw.get("id")
    if not isinstance(service_id, str) or not service_id:
        raise ClientsError(f"{path}.id must be a non-empty string")
    address = raw.get("address")
    if not isinstance(address, str) or not address:
        raise ClientsError(f"{path}.address must be a non-empty string")
    port = raw.get("port")
    if not isinstance(port, int) or isinstance(port, bool):
        raise ClientsError(f"{path}.port must be an integer")
    exposure = _parse_exposure(raw.get("exposure", "tailnet"), f"{path}.exposure")
    try:
        allowlist = parse_egress_allowlist(raw.get("egress_allowlist", []))
    except EgressError as exc:
        raise ClientsError(f"{path}.egress_allowlist: {exc}") from exc
    return ServiceEntry(
        id=service_id,
        address=address,
        port=port,
        exposure=exposure,
        routes=_parse_routes(raw.get("routes"), f"{path}.routes"),
        egress_allowlist=allowlist,
        secrets=parse_secret_refs(raw.get("secrets"), f"{path}.secrets"),
        compose_service=_parse_compose_service(
            raw.get("compose_service"), f"{path}.compose_service"
        ),
    )


def _parse_compose_service(raw: Any, path: str) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, str) or not COMPOSE_SERVICE.fullmatch(raw):
        raise ClientsError(f"{path} must be a compose service name")
    return raw


def parse_service_document(raw: dict[str, Any]) -> ServiceDocument:
    version = raw.get("version")
    if version != 1:
        raise ClientsError(f"unsupported service document version: {version!r}")
    services_raw = raw.get("services")
    if not isinstance(services_raw, list) or not services_raw:
        raise ClientsError("services must be a non-empty list")
    services: list[ServiceEntry] = []
    for idx, item in enumerate(services_raw):
        if not isinstance(item, dict):
            raise ClientsError(f"services[{idx}] must be an object")
        services.append(parse_service_entry(item, f"services[{idx}]"))
    ids = [service.id for service in services]
    if len(ids) != len(set(ids)):
        raise ClientsError("service ids must be unique")
    services_sorted = tuple(sorted(services, key=lambda service: service.id))
    return ServiceDocument(version=1, services=services_sorted)


def load_service_document(paths: SzejoPaths) -> ServiceDocument:
    path = paths.config_path("service")
    if not path.is_file():
        raise ClientsError(f"missing service config: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ClientsError(f"invalid JSON in {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ClientsError(f"expected JSON object in {path}")
    messages = validate_instance(raw, SERVICE_SCHEMA, paths=paths)
    if messages:
        lines = [format_validation_error(path, message) for message in messages]
        raise ClientsError("\n".join(lines))
    return parse_service_document(raw)


def parse_network_client(raw: dict[str, Any]) -> NetworkClient:
    version = raw.get("version")
    if version != 1:
        raise ClientsError(f"unsupported client version: {version!r}")
    client_id = raw.get("id")
    if not isinstance(client_id, str) or not client_id:
        raise ClientsError("client id must be a non-empty string")
    address = raw.get("address")
    if not isinstance(address, str) or not address:
        raise ClientsError(f"client {client_id}: address must be a non-empty string")
    port = raw.get("port")
    if not isinstance(port, int) or isinstance(port, bool):
        raise ClientsError(f"client {client_id}: port must be an integer")
    exposure = _parse_exposure(raw.get("exposure"), f"client {client_id}: exposure")
    status = raw.get("status")
    if status not in ("present", "missing"):
        raise ClientsError(f"client {client_id}: status must be 'present' or 'missing'")
    approval_raw = raw.get("public_approval")
    approval: PublicApproval | None
    if exposure == "public":
        if approval_raw not in ("pending", "approved"):
            raise ClientsError(
                f"client {client_id}: public_approval must be 'pending' or 'approved'"
            )
        approval = approval_raw
    else:
        if "public_approval" in raw:
            raise ClientsError(
                f"client {client_id}: public_approval is only valid for public exposure"
            )
        approval = None
    try:
        allowlist = parse_egress_allowlist(raw.get("egress_allowlist", []))
    except EgressError as exc:
        raise ClientsError(f"client {client_id}: egress_allowlist: {exc}") from exc
    return NetworkClient(
        version=1,
        id=client_id,
        address=address,
        port=port,
        exposure=exposure,
        status=status,
        routes=_parse_routes(raw.get("routes"), f"client {client_id}: routes"),
        egress_allowlist=allowlist,
        public_approval=approval,
        secrets=parse_secret_refs(raw.get("secrets"), f"client {client_id}: secrets"),
    )


def load_network_client(path: Path, paths: SzejoPaths) -> NetworkClient:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ClientsError(f"invalid JSON in {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ClientsError(f"expected JSON object in {path}")
    messages = validate_instance(raw, CLIENT_SCHEMA, paths=paths)
    if messages:
        lines = [format_validation_error(path, message) for message in messages]
        raise ClientsError("\n".join(lines))
    client = parse_network_client(raw)
    if path.stem != client.id and not path.name.endswith(".example.json"):
        raise ClientsError(f"client id {client.id!r} does not match file name {path.name}")
    return client


def list_client_files(paths: SzejoPaths) -> list[Path]:
    directory = clients_dir(paths)
    if not directory.is_dir():
        return []
    return sorted(
        path
        for path in directory.glob("*.json")
        if path.is_file() and not path.name.endswith(".example.json")
    )


def load_existing_clients(paths: SzejoPaths) -> dict[str, NetworkClient]:
    clients: dict[str, NetworkClient] = {}
    for path in list_client_files(paths):
        client = load_network_client(path, paths)
        clients[client.id] = client
    return clients


def _target_unchanged(service: ServiceEntry, existing: NetworkClient) -> bool:
    return (
        existing.address == service.address
        and existing.port == service.port
        and existing.routes == service.routes
    )


def _resolve_public_approval(
    service: ServiceEntry,
    existing: NetworkClient | None,
) -> PublicApproval | None:
    if service.exposure != "public":
        return None
    if (
        existing is not None
        and existing.public_approval == "approved"
        and _target_unchanged(service, existing)
    ):
        return "approved"
    return "pending"


def client_from_service(
    service: ServiceEntry,
    *,
    status: ClientStatus,
    existing: NetworkClient | None,
) -> NetworkClient:
    return NetworkClient(
        version=1,
        id=service.id,
        address=service.address,
        port=service.port,
        exposure=service.exposure,
        status=status,
        routes=service.routes,
        egress_allowlist=service.egress_allowlist,
        public_approval=_resolve_public_approval(service, existing),
        secrets=service.secrets,
    )


def write_client(paths: SzejoPaths, client: NetworkClient) -> bool:
    payload = client.to_dict()
    messages = validate_instance(payload, CLIENT_SCHEMA, paths=paths)
    if messages:
        raise ClientsError(
            "\n".join(format_validation_error(client_path(paths, client.id), m) for m in messages)
        )
    return atomic_write_text(client_path(paths, client.id), dumps_json(payload))


@dataclass(frozen=True)
class Written:
    client: NetworkClient
    changed: bool


def discover(szejo: SzejoPaths) -> list[Written]:
    document = load_service_document(szejo)
    existing = load_existing_clients(szejo)
    results: list[Written] = []
    for service in document.services:
        client = client_from_service(
            service,
            status="present",
            existing=existing.get(service.id),
        )
        results.append(Written(client, write_client(szejo, client)))
    known = set(document.by_id())
    for client_id, previous in sorted(existing.items()):
        if client_id in known:
            continue
        missing = NetworkClient(
            version=previous.version,
            id=previous.id,
            address=previous.address,
            port=previous.port,
            exposure=previous.exposure,
            status="missing",
            routes=previous.routes,
            egress_allowlist=previous.egress_allowlist,
            public_approval=previous.public_approval,
            secrets=previous.secrets,
        )
        results.append(Written(missing, write_client(szejo, missing)))
    _audit(
        szejo,
        audit.SERVICES_DISCOVERED,
        {"services": sorted(known), "updated": sum(1 for item in results if item.changed)},
    )
    return results


def discover_clients(paths: SzejoPaths | None = None) -> int:
    szejo = paths or find_szejo_paths()
    results = discover(szejo)
    for item in results:
        suffix = " (missing)" if item.client.status == "missing" and item.changed else ""
        verb = "wrote" if item.changed else "unchanged"
        print(f"{verb} {client_path(szejo, item.client.id)}{suffix}")
    written = sum(1 for item in results if item.changed)
    print(f"discover complete ({written} updated)")
    return 0


def register(szejo: SzejoPaths, client_id: str) -> Written:
    if not client_id:
        raise ClientsError("register requires a service id")
    document = load_service_document(szejo)
    service = document.by_id().get(client_id)
    if service is None:
        raise ServiceNotFound(f"service id not found in .szejo/service.json: {client_id}")
    existing = load_existing_clients(szejo).get(client_id)
    client = client_from_service(service, status="present", existing=existing)
    changed = write_client(szejo, client)
    _audit(szejo, audit.SERVICE_REGISTERED, {"service_id": client.id, "changed": changed})
    return Written(client, changed)


def register_client(client_id: str, paths: SzejoPaths | None = None) -> int:
    if not client_id:
        raise ClientsError("register requires a service id")
    szejo = paths or find_szejo_paths()
    item = register(szejo, client_id)
    verb = "wrote" if item.changed else "unchanged"
    print(f"{verb} {client_path(szejo, item.client.id)}")
    return 0


def _audit(szejo: SzejoPaths, action: str, data: dict[str, Any]) -> None:
    try:
        audit.append(audit.resolve_path(szejo.root), action, data)
    except audit.AuditError as exc:
        raise ClientsError(str(exc)) from exc


def cmd_discover() -> int:
    try:
        return discover_clients()
    except (ClientsError, ContractError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


def cmd_register(client_id: str) -> int:
    try:
        return register_client(client_id)
    except (ClientsError, ContractError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
