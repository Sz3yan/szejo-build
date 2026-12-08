from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from typing import Any

from szejo import deploy, gate, release_key, server
from szejo.discovery import SzejoDiscoveryError, SzejoPaths, find_szejo_paths
from szejo.schemautil import ContractError

TOKEN_ENV = "SZEJO_ACCESS_TOKEN"
URL_ENV = "SZEJO_BUILD_URL"


def _base_url(paths: SzejoPaths) -> str:
    configured = os.environ.get(URL_ENV)
    if configured:
        return configured.rstrip("/")
    settings = server.load_settings(paths)
    host = f"[{settings.host}]" if ":" in settings.host else settings.host
    return f"http://{host}:{settings.port}"


def _call(paths: SzejoPaths, path: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    token = os.environ.get(TOKEN_ENV)
    if not token:
        raise gate.GateError(
            401, "missing_token", f"set {TOKEN_ENV} to a person token after step-up"
        )
    request = urllib.request.Request(
        _base_url(paths) + path,
        data=json.dumps(body).encode("utf-8"),
        method="POST",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as exc:
        try:
            payload = json.loads(exc.read())
        except json.JSONDecodeError:
            payload = {}
        return exc.code, payload
    except (urllib.error.URLError, OSError) as exc:
        raise gate.GateError(503, "unreachable", f"szejod is not reachable: {exc}") from exc


def _fail(message: str) -> int:
    print(f"deploy: {message}", file=sys.stderr)
    return 1


def _ask(prompt: str) -> bool:
    print(prompt, end="", flush=True)
    return sys.stdin.readline().strip().lower() in ("y", "yes")


def _report(status: int, payload: dict[str, Any], done: str) -> int:
    if status == 200:
        print(f"{done}: {payload['id']} is {payload['status']}")
        return 0
    error = payload.get("error", {})
    return _fail(f"refused ({status} {error.get('code', 'error')}): {error.get('message', '')}")


def cmd_approve(deploy_id: str, *, assume_yes: bool) -> int:
    try:
        paths = find_szejo_paths()
        plan = gate.load_plan(paths, deploy_id)
        print(deploy.render(plan))
        body: dict[str, Any] = {"plan_hash": plan["plan_hash"]}
        if not assume_yes and not _ask(f"approve {deploy_id}? [y/N] "):
            return _fail("not approved")
        if plan["destructive"]:
            print("this plan is destructive:")
            for reason in plan["destructive_reasons"]:
                print(f"  - {reason}")
            if not assume_yes and not _ask("confirm the destructive change? [y/N] "):
                return _fail("not approved")
            body["confirm_destructive"] = True
        status, payload = _call(paths, f"/v1/build/deploys/{deploy_id}/approve", body)
    except (gate.GateError, SzejoDiscoveryError, ContractError, OSError) as exc:
        return _fail(str(exc))
    return _report(status, payload, "approved")


def cmd_reject(deploy_id: str, reason: str | None) -> int:
    try:
        paths = find_szejo_paths()
        gate.load_plan(paths, deploy_id)
        body = {"reason": reason} if reason else {}
        status, payload = _call(paths, f"/v1/build/deploys/{deploy_id}/reject", body)
    except (gate.GateError, SzejoDiscoveryError, ContractError, OSError) as exc:
        return _fail(str(exc))
    return _report(status, payload, "rejected")


def cmd_apply(service_id: str) -> int:
    try:
        paths = find_szejo_paths()
        plan = deploy.last_plan(paths, service_id)
        if plan is None:
            return _fail(f"no plan for {service_id}; run szejo deploy {service_id} --plan")
        state = gate.load_state(paths, plan["id"])
        if state["status"] == "proposed":
            return _fail(f"approval required: run szejo approve {plan['id']}")
        record = gate.apply(paths, plan["id"], gate.DockerCompose())
    except gate.GateError as exc:
        return _fail(f"blocked ({exc.code}): {exc}")
    except (deploy.DeployError, SzejoDiscoveryError, ContractError, OSError) as exc:
        return _fail(str(exc))
    print(f"applied: {record['id']} is {record['status']}")
    return 0


def cmd_key_generate() -> int:
    try:
        paths = find_szejo_paths()
        path, key = release_key.generate(paths)
    except (release_key.ReleaseKeyError, SzejoDiscoveryError, OSError) as exc:
        return _fail(str(exc))
    print(f"release key {key} written to {path} (mode 0600); seal it with age or sops")
    return 0


def cmd_rollback(deploy_id: str) -> int:
    try:
        paths = find_szejo_paths()
        record = gate.rollback(paths, deploy_id, gate.DockerCompose())
    except gate.GateError as exc:
        return _fail(f"rollback refused ({exc.code}): {exc}")
    except (deploy.DeployError, SzejoDiscoveryError, ContractError, OSError) as exc:
        return _fail(str(exc))
    print(f"rolled back: {record['id']} is {record['status']}")
    return 0
