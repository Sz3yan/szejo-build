from __future__ import annotations

import hashlib
import json
import secrets
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from szejo import audit
from szejo.clients import (
    ClientsError,
    NetworkClient,
    ServiceEntry,
    load_existing_clients,
    load_service_document,
)
from szejo.compose import COMPOSE_FILENAME
from szejo.discovery import SzejoDiscoveryError, SzejoPaths, find_szejo_paths
from szejo.egress import EgressRule
from szejo.schemautil import ContractError, atomic_write_text, dumps_json

DEPLOYS_DIR = Path(".szejo") / "deploys"
APPROVAL_REQUIRED = "approval required (see prompt 6)"


class DeployError(Exception):
    pass


class UnknownService(DeployError):
    pass


@dataclass(frozen=True)
class Finding:
    file: str
    rule: str
    line: int


class DeployBlocked(DeployError):
    def __init__(self, findings: list[Finding]) -> None:
        names = ", ".join(f"{item.file}:{item.line} ({item.rule})" for item in findings)
        super().__init__(f"secrets scan blocked the plan: {names}")
        self.findings = findings


def _run(args: list[str], *, cwd: Path, stdout: Any = subprocess.PIPE) -> str:
    if shutil.which(args[0]) is None:
        raise DeployError(f"required tool not found on PATH: {args[0]}")
    result = subprocess.run(
        args, cwd=str(cwd), stdout=stdout, stderr=subprocess.PIPE, text=True, check=False
    )
    if result.returncode != 0:
        detail = (result.stderr or "").strip().splitlines()
        raise DeployError(f"{' '.join(args[:3])} failed: {detail[-1] if detail else 'error'}")
    return result.stdout or ""


def _compose_args(paths: SzejoPaths, *args: str) -> list[str]:
    compose_file = paths.root / COMPOSE_FILENAME
    if not compose_file.is_file():
        raise DeployError(f"missing compose file: {compose_file}")
    return [
        "docker",
        "compose",
        "-f",
        str(compose_file),
        "--project-directory",
        str(paths.root),
        *args,
    ]


def compose_config(paths: SzejoPaths) -> dict[str, Any]:
    raw = _run(_compose_args(paths, "config", "--format", "json"), cwd=paths.root)
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise DeployError("docker compose config did not return JSON") from exc


def compose_build(paths: SzejoPaths, service: str) -> None:
    _run(_compose_args(paths, "build", service), cwd=paths.root, stdout=sys.stderr)


def image_id(paths: SzejoPaths, ref: str) -> str:
    try:
        digest = _run(["docker", "image", "inspect", "--format", "{{.Id}}", ref], cwd=paths.root)
    except DeployError:
        raise DeployError(f"image {ref} is not present locally (no registry pulls)") from None
    return digest.strip()


def gitleaks_binary() -> str:
    found = shutil.which("gitleaks")
    if found:
        return found
    local = Path.home() / ".local" / "bin" / "gitleaks"
    if local.is_file():
        return str(local)
    raise DeployError("gitleaks not found: run make gate once to install it; the plan is refused")


def gitleaks_scan(root: Path, targets: list[Path]) -> list[Finding]:
    binary = gitleaks_binary()
    findings: list[Finding] = []
    for target in targets:
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            empty = Path(tmp) / "ignore"
            empty.write_text("", encoding="utf-8")
            result = subprocess.run(
                [
                    binary,
                    "dir",
                    "--no-banner",
                    "--redact",
                    "--exit-code",
                    "0",
                    "--gitleaks-ignore-path",
                    str(empty),
                    "--report-format",
                    "json",
                    "--report-path",
                    str(report),
                    str(target),
                ],
                cwd=str(root),
                capture_output=True,
                text=True,
                check=False,
            )
            if result.returncode != 0 or not report.is_file():
                raise DeployError(f"gitleaks could not scan {_relative(root, target)}")
            for item in json.loads(report.read_text(encoding="utf-8") or "[]"):
                findings.append(
                    Finding(
                        file=_relative(root, Path(item.get("File", str(target)))),
                        rule=str(item.get("RuleID", "unknown")),
                        line=int(item.get("StartLine", 0)),
                    )
                )
    return sorted(set(findings), key=lambda f: (f.file, f.line, f.rule))


def _relative(root: Path, path: Path) -> str:
    full = path if path.is_absolute() else root / path
    try:
        return full.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return full.name


def _env_files(directory: Path) -> list[Path]:
    if not directory.is_dir():
        return []
    return sorted(path for path in directory.glob(".env*") if path.is_file())


def scan_targets(root: Path, compose_service: dict[str, Any] | None) -> list[Path]:
    targets = _env_files(root)
    build = (compose_service or {}).get("build")
    if isinstance(build, dict) and build.get("context"):
        context = Path(build["context"])
        context = context if context.is_absolute() else root / context
        targets = [context, *(p for p in _env_files(context) if p not in targets), *targets]
    seen: list[Path] = []
    for target in targets:
        if target not in seen:
            seen.append(target)
    return seen


def _rule(rule: EgressRule) -> dict[str, Any]:
    return {
        "domain": rule.domain,
        "methods": list(rule.methods),
        "paths": list(rule.paths),
        "https_connect": rule.https_connect,
    }


def _named_volumes(compose_service: dict[str, Any] | None) -> list[str]:
    names: list[str] = []
    for mount in (compose_service or {}).get("volumes") or []:
        if isinstance(mount, dict) and mount.get("type") == "volume" and mount.get("source"):
            names.append(str(mount["source"]))
    return sorted(set(names))


def deploys_dir(paths: SzejoPaths) -> Path:
    return paths.root / DEPLOYS_DIR


def load_plans(paths: SzejoPaths) -> list[dict[str, Any]]:
    directory = deploys_dir(paths)
    if not directory.is_dir():
        return []
    plans: list[dict[str, Any]] = []
    for path in sorted(directory.glob("dp-*.json")):
        try:
            plans.append(json.loads(path.read_text(encoding="utf-8")))
        except json.JSONDecodeError:
            continue
    return plans


def last_plan(paths: SzejoPaths, service_id: str) -> dict[str, Any] | None:
    mine = [plan for plan in load_plans(paths) if plan.get("service_id") == service_id]
    return max(mine, key=lambda plan: plan.get("created_at", ""), default=None)


def plan_hash(plan: dict[str, Any]) -> str:
    body = {key: value for key, value in plan.items() if key != "plan_hash"}
    encoded = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _changed(desired: ServiceEntry, current: NetworkClient) -> bool:
    return (
        desired.address != current.address
        or desired.port != current.port
        or desired.exposure != current.exposure
        or desired.routes != current.routes
        or desired.egress_allowlist != current.egress_allowlist
        or desired.secrets != current.secrets
    )


def _validate(plan: dict[str, Any]) -> None:
    from szejo.server import contract_validator

    errors = list(contract_validator("DeployPlan").iter_errors(plan))
    if errors:
        raise ContractError(f"plan does not match DeployPlan: {errors[0].message}")


def _audit(paths: SzejoPaths, action: str, data: dict[str, Any]) -> None:
    try:
        audit.append(audit.resolve_path(paths.root), action, data)
    except audit.AuditError as exc:
        raise DeployError(str(exc)) from exc


def plan(service_id: str, paths: SzejoPaths, *, now: datetime | None = None) -> dict[str, Any]:
    try:
        desired = load_service_document(paths).by_id().get(service_id)
        current = load_existing_clients(paths).get(service_id)
    except ClientsError as exc:
        raise DeployError(str(exc)) from exc
    if desired is None and current is None:
        raise UnknownService(
            f"service id not in .szejo/service.json or network/clients: {service_id}"
        )
    previous = last_plan(paths, service_id)
    previous_service = (previous or {}).get("services", [{}])[0]
    if desired is not None:
        compose_name = desired.compose_service or service_id
    else:
        compose_name = previous_service.get("compose_service") or service_id
    config = compose_config(paths)
    compose_service = (config.get("services") or {}).get(compose_name)
    if desired is not None and compose_service is None:
        raise DeployError(f"no compose service {compose_name!r} in {COMPOSE_FILENAME}")

    targets = scan_targets(paths.root, compose_service if desired is not None else None)
    findings = gitleaks_scan(paths.root, targets) if targets else []
    if findings:
        _audit(
            paths,
            audit.DEPLOY_BLOCKED,
            {
                "service_id": service_id,
                "findings": [{"file": f.file, "line": f.line, "rule": f.rule} for f in findings],
            },
        )
        raise DeployBlocked(findings)

    if desired is None:
        image = {"ref": None, "digest": None, "built": False}
        volumes: list[str] = []
        before = sorted(
            set(previous_service.get("volumes", [])) | set(_named_volumes(compose_service))
        )
        action = "delete"
    else:
        build = compose_service.get("build")
        if build:
            compose_build(paths, compose_name)
            ref = compose_service.get("image") or f"{config.get('name', 'szejo')}-{compose_name}"
        else:
            ref = compose_service.get("image")
            if not ref:
                raise DeployError(f"compose service {compose_name!r} has neither build nor image")
        image = {"ref": ref, "digest": image_id(paths, ref), "built": bool(build)}
        volumes = _named_volumes(compose_service)
        before = list(previous_service.get("volumes", []))
        if current is None:
            action = "create"
        elif (
            _changed(desired, current)
            or (previous or {}).get("image", {}).get("digest") != image["digest"]
        ):
            action = "update"
        else:
            action = "unchanged"
    removed = sorted(set(before) - set(volumes))

    old_rules = [_rule(r) for r in current.egress_allowlist] if current else []
    new_rules = [_rule(r) for r in desired.egress_allowlist] if desired else []
    old_exposure = current.exposure if current else None
    new_exposure = desired.exposure if desired else None
    exposure_change = (
        None if old_exposure == new_exposure else {"from": old_exposure, "to": new_exposure}
    )

    reasons: list[str] = []
    if action == "delete":
        reasons.append(f"service {service_id} is deleted")
    reasons.extend(f"volume {name} is removed" for name in removed)
    if exposure_change and "public" in (old_exposure, new_exposure):
        reasons.append(
            f"public exposure change: {old_exposure or 'none'} -> {new_exposure or 'none'}"
        )

    created = (now or datetime.now(UTC)).isoformat()
    document: dict[str, Any] = {
        "id": "dp-" + secrets.token_hex(6),
        "version": 1,
        "service_id": service_id,
        "created_at": created,
        "action": action,
        "services": [
            {
                "id": service_id,
                "compose_service": compose_name,
                "action": action,
                "volumes": volumes,
                "volumes_removed": removed,
            }
        ],
        "image": image,
        "secrets": [
            {"name": name, "ref": str(ref)} for name, ref in (desired.secrets if desired else ())
        ],
        "destructive": bool(reasons),
        "destructive_reasons": reasons,
        "egress_changes": {
            "added": [rule for rule in new_rules if rule not in old_rules],
            "removed": [rule for rule in old_rules if rule not in new_rules],
        },
        "exposure_change": exposure_change,
        "scan": {
            "tool": "gitleaks",
            "paths": [_relative(paths.root, target) for target in targets],
            "clean": True,
        },
    }
    document["plan_hash"] = plan_hash(document)
    _validate(document)
    atomic_write_text(deploys_dir(paths) / f"{document['id']}.json", dumps_json(document))
    _audit(
        paths,
        audit.DEPLOY_PROPOSED,
        {
            "deploy_id": document["id"],
            "service_id": service_id,
            "action": action,
            "destructive": document["destructive"],
            "image_digest": image["digest"],
            "plan_hash": document["plan_hash"],
        },
    )
    return document


def render(document: dict[str, Any]) -> str:
    image = document["image"]
    lines = [
        f"deploy plan {document['id']} for {document['service_id']}: {document['action']}",
        f"  image: {image['ref'] or '-'} {image['digest'] or ''}".rstrip(),
        f"  destructive: {'yes' if document['destructive'] else 'no'}",
    ]
    lines.extend(f"    - {reason}" for reason in document["destructive_reasons"])
    for service in document["services"]:
        lines.append(
            f"  service {service['compose_service']}: {service['action']},"
            f" volumes {service['volumes'] or '-'}, removed {service['volumes_removed'] or '-'}"
        )
    for item in document["secrets"]:
        lines.append(f"  secret {item['name']} <- {item['ref']}")
    changes = document["egress_changes"]
    for kind in ("added", "removed"):
        for rule in changes[kind]:
            lines.append(f"  egress {kind}: {' '.join(rule['methods'])} {rule['domain']}")
    if document["exposure_change"]:
        change = document["exposure_change"]
        lines.append(f"  exposure: {change['from'] or 'none'} -> {change['to'] or 'none'}")
    lines.append(f"  scanned: {', '.join(document['scan']['paths']) or '-'} (gitleaks, clean)")
    lines.append(f"  plan_hash: {document['plan_hash']}")
    lines.append("  nothing was changed in production")
    return "\n".join(lines)


def cmd_deploy(service_id: str, *, plan_only: bool, as_json: bool) -> int:
    if not plan_only:
        print(f"deploy: {APPROVAL_REQUIRED}; run szejo deploy {service_id} --plan", file=sys.stderr)
        return 1
    try:
        paths = find_szejo_paths()
        document = plan(service_id, paths)
    except (DeployError, ContractError, SzejoDiscoveryError, OSError) as exc:
        print(f"deploy: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(document, indent=2, sort_keys=True) if as_json else render(document))
    return 0
