from __future__ import annotations

import json
import re
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from szejo import audit, deploy, release, release_key
from szejo.auth import Identity
from szejo.discovery import SzejoPaths
from szejo.schemautil import atomic_write_text, dumps_json

DEPLOY_ID = re.compile(r"^dp-[a-f0-9]{12}$")
STATE_DIR = "state"
SHA256 = re.compile(r"^sha256:[a-f0-9]{64}$")


class GateError(Exception):
    def __init__(self, status: int, code: str, message: str, event_id: str | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.event_id = event_id


class ComposeRunner(Protocol):
    def up(self, paths: SzejoPaths, compose_services: list[str]) -> None: ...

    def remove(self, paths: SzejoPaths, compose_services: list[str]) -> None: ...

    def restore(
        self, paths: SzejoPaths, compose_services: list[str], image_ref: str, digest: str
    ) -> None: ...


class DockerCompose:
    def up(self, paths: SzejoPaths, compose_services: list[str]) -> None:
        deploy._run(
            deploy._compose_args(paths, "up", "-d", "--no-build", *compose_services),
            cwd=paths.root,
        )

    def restore(
        self, paths: SzejoPaths, compose_services: list[str], image_ref: str, digest: str
    ) -> None:
        deploy._run(["docker", "tag", digest, image_ref], cwd=paths.root)
        self.up(paths, compose_services)

    def remove(self, paths: SzejoPaths, compose_services: list[str]) -> None:
        deploy._run(
            deploy._compose_args(paths, "rm", "-sf", *compose_services),
            cwd=paths.root,
        )


def _now() -> str:
    return datetime.now(UTC).isoformat()


def state_path(paths: SzejoPaths, deploy_id: str) -> Path:
    return deploy.deploys_dir(paths) / STATE_DIR / f"{deploy_id}.json"


def load_plan(paths: SzejoPaths, deploy_id: str) -> dict[str, Any]:
    if not DEPLOY_ID.match(deploy_id):
        raise GateError(404, "not_found", "unknown deploy")
    path = deploy.deploys_dir(paths) / f"{deploy_id}.json"
    if not path.is_file():
        raise GateError(404, "not_found", "unknown deploy")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        raise GateError(404, "not_found", "unknown deploy") from None


def load_state(paths: SzejoPaths, deploy_id: str) -> dict[str, Any]:
    path = state_path(paths, deploy_id)
    if not path.is_file():
        return {"status": "proposed", "health": "unknown"}
    return json.loads(path.read_text(encoding="utf-8"))


def save_state(paths: SzejoPaths, deploy_id: str, state: dict[str, Any]) -> None:
    path = state_path(paths, deploy_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(path, dumps_json(state))


def record(plan: dict[str, Any], state: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "id": plan["id"],
        "service_id": plan["service_id"],
        "status": state["status"],
        "plan_hash": plan["plan_hash"],
        "image_digest": plan["image"]["digest"],
        "created_at": plan["created_at"],
    }
    for name in (
        "approved_by",
        "approved_at",
        "signature_key_id",
        "applied_at",
        "health",
        "reason",
    ):
        if state.get(name) is not None:
            out[name] = state[name]
    return out


def _require_proposed(state: dict[str, Any]) -> None:
    if state["status"] != "proposed":
        raise GateError(409, "not_proposed", f"deploy is {state['status']}, not proposed")


def approve(
    paths: SzejoPaths,
    deploy_id: str,
    body: dict[str, Any],
    identity: Identity,
) -> dict[str, Any]:
    plan = load_plan(paths, deploy_id)
    state = load_state(paths, deploy_id)
    _require_proposed(state)
    if identity.token_use != "person":
        raise GateError(403, "wrong_token_use", "only a person approves a deploy")
    if identity.step_up_at is None:
        raise GateError(403, "step_up_required", "approval needs a fresh passkey step-up")
    if body["plan_hash"] != plan["plan_hash"] or deploy.plan_hash(plan) != plan["plan_hash"]:
        raise GateError(409, "plan_hash_mismatch", "plan hash does not match the stored plan")
    if plan["destructive"] and body.get("confirm_destructive") is not True:
        raise GateError(
            422, "confirm_destructive_required", "a destructive plan needs a second confirmation"
        )
    digest = plan["image"]["digest"]
    signature, key = release_key.sign(paths, plan["plan_hash"], digest)
    approved_at = _now()
    common = {
        "deploy_id": deploy_id,
        "service_id": plan["service_id"],
        "plan_hash": plan["plan_hash"],
    }
    audit.append(
        audit.resolve_path(paths.root),
        audit.DEPLOY_APPROVED,
        {
            **common,
            "destructive": plan["destructive"],
            "confirmed_destructive": bool(plan["destructive"]),
        },
    )
    audit.append(
        audit.resolve_path(paths.root),
        audit.RELEASE_SIGNED,
        {**common, "image_digest": digest, "key_id": key},
    )
    state = {
        **state,
        "status": "approved",
        "approved_by": identity.subject,
        "approved_at": approved_at,
        "approved_plan_hash": plan["plan_hash"],
        "signature": signature,
        "signature_key_id": key,
    }
    save_state(paths, deploy_id, state)
    return record(plan, state)


def reject(
    paths: SzejoPaths, deploy_id: str, body: dict[str, Any], identity: Identity
) -> dict[str, Any]:
    plan = load_plan(paths, deploy_id)
    state = load_state(paths, deploy_id)
    _require_proposed(state)
    reason = body.get("reason")
    audit.append(
        audit.resolve_path(paths.root),
        audit.DEPLOY_REJECTED,
        {
            "deploy_id": deploy_id,
            "service_id": plan["service_id"],
            "plan_hash": plan["plan_hash"],
            **({"reason": reason} if reason else {}),
        },
    )
    state = {**state, "status": "rejected", "rejected_by": identity.subject}
    if reason:
        state["reason"] = reason
    save_state(paths, deploy_id, state)
    return record(plan, state)


def _blocked(
    paths: SzejoPaths, plan: dict[str, Any], status: int, code: str, message: str
) -> GateError:
    event = audit.append(
        audit.resolve_path(paths.root),
        audit.DEPLOY_BLOCKED,
        {
            "deploy_id": plan["id"],
            "service_id": plan["service_id"],
            "plan_hash": plan["plan_hash"],
            "code": code,
        },
    )
    return GateError(status, code, message, str(event["event_id"]))


def check_apply(paths: SzejoPaths, plan: dict[str, Any], state: dict[str, Any]) -> None:
    if state["status"] != "approved":
        raise _blocked(
            paths, plan, 409, "not_approved", f"deploy is {state['status']}, not approved"
        )
    approved_hash = state.get("approved_plan_hash")
    if (
        not approved_hash
        or deploy.plan_hash(plan) != approved_hash
        or plan["plan_hash"] != approved_hash
    ):
        raise _blocked(paths, plan, 409, "plan_changed", "plan changed since approval")
    signature = state.get("signature")
    digest = plan["image"]["digest"]
    if not signature:
        raise _blocked(paths, plan, 409, "unsigned", "release is not signed")
    try:
        valid = release_key.verify(paths, approved_hash, digest, signature)
    except release_key.ReleaseKeyError:
        valid = False
    if not valid:
        raise _blocked(paths, plan, 409, "bad_signature", "release signature does not verify")
    if digest is not None:
        try:
            local = deploy.image_id(paths, plan["image"]["ref"])
        except deploy.DeployError:
            local = None
        if local != digest:
            raise _blocked(
                paths, plan, 409, "image_changed", "local image is not the signed digest"
            )


def apply(
    paths: SzejoPaths,
    deploy_id: str,
    runner: ComposeRunner,
    health: release.Health | None = None,
) -> dict[str, Any]:
    plan = load_plan(paths, deploy_id)
    state = load_state(paths, deploy_id)
    check_apply(paths, plan, state)
    names = [item["compose_service"] for item in plan["services"]]
    try:
        if plan["action"] == "delete":
            runner.remove(paths, names)
        else:
            runner.up(paths, names)
    except (deploy.DeployError, subprocess.SubprocessError, OSError) as exc:
        state = {**state, "status": "failed", "reason": str(exc)[:500]}
        save_state(paths, deploy_id, state)
        raise _blocked(paths, plan, 500, "apply_failed", "compose failed; see szejod log") from exc
    state = {**state, "status": "applied", "applied_at": _now(), "health": "unknown"}
    audit.append(
        audit.resolve_path(paths.root),
        audit.DEPLOY_APPLIED,
        {
            "deploy_id": deploy_id,
            "service_id": plan["service_id"],
            "plan_hash": plan["plan_hash"],
            "image_digest": plan["image"]["digest"],
        },
    )
    save_state(paths, deploy_id, state)
    if plan["action"] == "delete" or plan["image"]["digest"] is None:
        return record(plan, state)
    release.record(paths, plan, state)
    release.supersede_older(paths, plan)
    outcome, reason = (health or release.HttpHealth()).wait(paths, plan["service_id"])
    if outcome:
        release.append_event(
            paths,
            audit.RELEASE_HEALTHY,
            {
                "deploy_id": deploy_id,
                "service_id": plan["service_id"],
                "image_digest": plan["image"]["digest"],
            },
        )
        state = {**state, "health": "healthy"}
        save_state(paths, deploy_id, state)
        return record(plan, state)
    try:
        return rollback(paths, deploy_id, runner, reason=f"unhealthy: {reason}", automatic=True)
    except GateError as exc:
        state = {**state, "reason": f"unhealthy: {reason}; {exc}"[:500]}
        save_state(paths, deploy_id, state)
        return record(plan, state)


def rollback(
    paths: SzejoPaths,
    deploy_id: str,
    runner: ComposeRunner,
    *,
    reason: str = "manual rollback",
    automatic: bool = False,
) -> dict[str, Any]:
    plan = load_plan(paths, deploy_id)
    state = load_state(paths, deploy_id)
    if state["status"] != "applied":
        raise GateError(409, "not_applied", f"deploy is {state['status']}, not applied")
    target = release.previous(paths, deploy_id)
    if target is None:
        raise GateError(409, "no_previous_release", "there is no previous release to roll back to")
    if not release.verify_previous(paths, target):
        raise GateError(409, "previous_unsigned", "the previous release does not verify")
    names = [item["compose_service"] for item in plan["services"]]
    try:
        runner.restore(paths, names, target["image_ref"], target["image_digest"])
    except (deploy.DeployError, subprocess.SubprocessError, OSError) as exc:
        raise GateError(500, "rollback_failed", "compose failed; see szejod log") from exc
    release.append_event(
        paths,
        audit.RELEASE_ROLLED_BACK,
        {
            "deploy_id": deploy_id,
            "service_id": plan["service_id"],
            "to_deploy_id": target["deploy_id"],
            "from_digest": plan["image"]["digest"],
            "to_digest": target["image_digest"],
            "automatic": automatic,
            "reason": reason[:500],
        },
    )
    release.mark(paths, deploy_id, "rolled_back")
    release.mark(paths, target["deploy_id"], "restored")
    state = {**state, "status": "rolled_back", "health": "rolled_back", "reason": reason[:500]}
    save_state(paths, deploy_id, state)
    return record(plan, state)
