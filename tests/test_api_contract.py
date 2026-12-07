from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

API = Path(__file__).resolve().parents[1] / "api"
SPEC = json.loads((API / "openapi.json").read_text())
AUDIT_SCHEMA = json.loads((API / "schemas" / "audit-event.v1.schema.json").read_text())
GROUPS = ("bot", "build", "atlas")
STATUSES = {"implemented", "cli-only", "planned", "later"}
SECRET_FIELDS = {"password", "secret", "token", "credential", "private_key"}
IDENTITY_HEADERS = {"x-user", "x-user-id", "x-identity", "x-tenant", "x-forwarded-user", "x-email"}


def operations():
    for path, item in SPEC["paths"].items():
        for method, operation in item.items():
            yield path, method, operation


def property_names(node):
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "properties" and isinstance(value, dict):
                yield from value
            yield from property_names(value)
    elif isinstance(node, list):
        for item in node:
            yield from property_names(item)


def test_contract_name_and_groups():
    assert SPEC["info"]["x-contract"] == "szejo.api/v1"
    for path, _, operation in operations():
        match = re.match(r"^/v1/(bot|build|atlas)/", path)
        assert match, path
        assert operation["tags"] == [match.group(1)]


def test_every_operation_names_one_unique_audit_event():
    events = [operation["x-audit-event"] for _, _, operation in operations()]
    assert len(events) == len(set(events))
    for event in events:
        assert re.fullmatch(r"[a-z]+(\.[a-z_]+){2}", event), event
    operation_ids = [operation["operationId"] for _, _, operation in operations()]
    assert len(operation_ids) == len(set(operation_ids))


def test_audit_event_prefix_matches_group():
    for path, _, operation in operations():
        group = path.split("/")[2]
        assert operation["x-audit-event"].startswith(f"{group}."), path


def test_status_and_sink_are_known():
    for path, _, operation in operations():
        assert operation["x-status"] in STATUSES, path
        assert operation["x-audit-sink"] in {"chain", "log"}, path
        if path.startswith("/v1/atlas/"):
            assert operation["x-status"] == "later", path


def test_every_route_is_authenticated_unless_public_and_scopes_are_declared():
    schemes = SPEC["components"]["securitySchemes"]
    assert set(schemes) == {"mainframe", "scopedKey"}
    for path, _, operation in operations():
        if operation.get("x-public"):
            assert operation["security"] == []
            assert operation["x-audit-sink"] == "log"
            continue
        assert {next(iter(entry)) for entry in operation["security"]} == set(schemes), path
        for entry in operation["security"]:
            for scopes in entry.values():
                assert scopes, path
                assert all(scope.startswith(path.split("/")[2] + ":") for scope in scopes), path
        assert "401" in operation["responses"] and "403" in operation["responses"], path


def test_every_response_carries_the_audit_event_header():
    for path, _, operation in operations():
        for code, response in operation["responses"].items():
            assert "X-Szejo-Audit-Event" in response["headers"], (path, code)


def test_identity_is_never_a_parameter():
    for path, _, operation in operations():
        for parameter in operation.get("parameters", []):
            assert parameter["name"].lower() not in IDENTITY_HEADERS, path


def test_no_secret_valued_fields_anywhere():
    assert not {name.lower() for name in property_names(SPEC)} & SECRET_FIELDS


def test_schemas_are_valid_json_schema():
    Draft202012Validator.check_schema(AUDIT_SCHEMA)
    for schema in SPEC["components"]["schemas"].values():
        Draft202012Validator.check_schema(schema)


def test_vault_ref_grammar():
    pattern = re.compile(SPEC["components"]["schemas"]["VaultRef"]["pattern"])
    for good in ("vault://atlas/virustotal#v2", "vault://build/age-key", "vault://bot/a.b_c-d#v10"):
        assert pattern.fullmatch(good), good
    for bad in ("vault:/x/y", "https://x/y", "hunter2", "vault://x", "vault://Atlas/key"):
        assert not pattern.fullmatch(bad), bad


def test_local_refs_resolve():
    def walk(node):
        if isinstance(node, dict):
            target = node.get("$ref")
            if isinstance(target, str):
                if target.startswith("#/"):
                    cursor = SPEC
                    for part in target[2:].split("/"):
                        cursor = cursor[part]
                else:
                    assert (API / target.split("#")[0]).exists(), target
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(SPEC)


def make_event(sequence, previous_hash, action):
    body = {
        "sequence": sequence,
        "event_id": str(uuid.uuid4()),
        "recorded_at": datetime.now(UTC).isoformat(),
        "source": "bot",
        "action": action,
        "data": {},
        "previous_hash": previous_hash,
    }
    encoded = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return {**body, "hash": hashlib.sha256(encoded).hexdigest()}


def test_audit_event_schema_accepts_a_chain_and_rejects_bad_events():
    validator = Draft202012Validator(AUDIT_SCHEMA)
    first = make_event(1, None, "bot.audit.appended")
    second = make_event(2, first["hash"], "bot.audit.verified")
    validator.validate(first)
    validator.validate(second)
    with pytest.raises(Exception):
        validator.validate({**first, "source": "unknown"})
    with pytest.raises(Exception):
        validator.validate({**first, "extra": 1})
    with pytest.raises(Exception):
        validator.validate({**first, "action": "Not An Event"})


def test_every_audit_event_name_fits_the_action_pattern():
    pattern = re.compile(AUDIT_SCHEMA["properties"]["action"]["pattern"])
    for _, _, operation in operations():
        assert pattern.fullmatch(operation["x-audit-event"])
