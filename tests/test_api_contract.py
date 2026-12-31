from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

API = Path(__file__).resolve().parents[1] / "api"
SPEC = json.loads((API / "openapi.json").read_text())
AUDIT_SCHEMA = json.loads((API / "schemas" / "audit-event.v1.schema.json").read_text())
PORTFOLIO_CHANGELOG = json.loads(
    (Path(__file__).parent / "fixtures" / "portfolio-changelog-24f0cb6.json").read_text()
)
GROUPS = ("bot", "build", "atlas")
STATUSES = {"implemented", "cli-only", "planned", "later"}
SECRET_FIELDS = {
    "password",
    "secret",
    "token",
    "credential",
    "private_key",
    "access_token",
    "refresh_token",
    "id_token",
    "key",
    "value",
    "enrolment_code",
    "api_key",
    "d",
}
ALLOWED_SECRET_VALUES = {
    ("AccessToken", "access_token"),
    ("ScopedKeyCreated", "key"),
    ("EnrolmentCreated", "enrolment_code"),
    ("EnrolmentRedeem", "enrolment_code"),
    ("VaultSecretWrite", "value"),
    ("VaultSecretValue", "value"),
}
NOT_SECRET_VALUES = {("AtlasVerifyRequest", "value")}
EVENT = re.compile(r"[a-z]+(\.[a-z_]+){2,3}")
TOKEN_USES = {"any", "machine", "person"}
IDENTITY_HEADERS = {"x-user", "x-user-id", "x-identity", "x-tenant", "x-forwarded-user", "x-email"}


def operations():
    for path, item in SPEC["paths"].items():
        for method, operation in item.items():
            if "x-static" not in operation:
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
        assert EVENT.fullmatch(event), event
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


def route_scopes(operation):
    for entry in operation["security"]:
        yield from next(iter(entry.values()))


EITHER_SCOPE = {("/v1/bot/agents/{id}", "get")}


def test_every_route_is_authenticated_unless_public_and_scopes_are_declared():
    schemes = SPEC["components"]["securitySchemes"]
    assert set(schemes) == {"mainframe", "scopedKey"}
    scope = re.compile(SPEC["components"]["schemas"]["Scope"]["pattern"])
    for path, method, operation in operations():
        group = path.split("/")[2]
        if operation.get("x-public"):
            assert operation["security"] == []
            assert operation["x-audit-sink"] == "log"
            continue
        assert EVENT.fullmatch(operation["x-denial-event"]), path
        assert operation["x-denial-event"].startswith(f"{group}."), path
        if operation.get("x-pre-auth"):
            assert operation["security"] == [], path
            assert "429" in operation["responses"], path
            continue
        if operation.get("x-credential-exchange"):
            assert operation["security"] == [{"scopedKey": []}], path
            assert {"401", "403", "429"} <= set(operation["responses"]), path
            continue
        entries = operation["security"]
        assert len(entries) == 1 or (path, method) in EITHER_SCOPE, path
        assert all(list(entry) == ["mainframe"] and entry["mainframe"] for entry in entries), path
        assert operation["x-token-use"] in TOKEN_USES, path
        scopes = list(route_scopes(operation))
        assert scopes, path
        for name in scopes:
            assert name.startswith(group + ":"), path
            assert scope.fullmatch(re.sub(r"\{[a-z_]+\}", "example", name)), (path, name)
        assert "401" in operation["responses"] and "403" in operation["responses"], path


def test_scoped_keys_are_only_accepted_by_the_token_endpoint():
    exchanges = [
        path for path, _, operation in operations() if {"scopedKey": []} in operation["security"]
    ]
    assert exchanges == ["/v1/bot/mainframe/token"]
    for path, _, operation in operations():
        for entry in operation["security"]:
            if "scopedKey" in entry:
                assert operation.get("x-credential-exchange"), path


PERSON_ONLY_SCOPES = {"build:approve", "bot:approve"}
NEVER_DELEGABLE = PERSON_ONLY_SCOPES | {"bot:admin"}


def test_no_route_requires_a_person_only_scope_from_a_machine():
    for path, _, operation in operations():
        if set(route_scopes(operation)) & PERSON_ONLY_SCOPES:
            assert operation["x-token-use"] == "person", path


def test_person_only_and_never_delegable_scopes_are_pinned():
    schemas = SPEC["components"]["schemas"]
    assert set(schemas["PersonOnlyScope"]["enum"]) == PERSON_ONLY_SCOPES
    assert set(schemas["NonDelegableScope"]["enum"]) == NEVER_DELEGABLE
    delegable = component_validator("DelegableScope")
    delegable.validate("bot:job")
    delegable.validate("build:sandbox")
    for scope in sorted(NEVER_DELEGABLE):
        assert not delegable.is_valid(scope), scope
    register = component_validator("AgentRegister")
    register.validate({"name": "agent", "mandate": {"scopes": ["bot:job", "build:sandbox"]}})
    for scope in sorted(NEVER_DELEGABLE):
        assert not register.is_valid({"name": "agent", "mandate": {"scopes": [scope]}}), scope
    exchange = component_validator("TokenExchange")
    exchange.validate({"grant_type": "urn:ietf:params:oauth:grant-type:token-exchange"})
    assert not exchange.is_valid({"grant_type": "client_credentials"})
    for scope in sorted(NEVER_DELEGABLE):
        grant = "urn:ietf:params:oauth:grant-type:token-exchange"
        assert not exchange.is_valid({"grant_type": grant, "scopes": [scope]}), scope


def test_no_scoped_key_can_hold_a_person_only_scope():
    validator = component_validator("ScopedKeyCreate")
    for scope in sorted(PERSON_ONLY_SCOPES):
        assert not validator.is_valid({"scopes": [scope]}), scope


def test_bot_routes_for_agents_jobs_approvals_and_gate_exist():
    paths = SPEC["paths"]
    for path in (
        "/v1/bot/jobs",
        "/v1/bot/jobs/{id}",
        "/v1/bot/jobs/{id}/cancel",
        "/v1/bot/findings",
        "/v1/bot/findings/{id}",
        "/v1/bot/approvals",
        "/v1/bot/approvals/{id}",
        "/v1/bot/approvals/{id}/grant",
        "/v1/bot/approvals/{id}/deny",
        "/v1/bot/agents",
        "/v1/bot/agents/{id}",
        "/v1/bot/agents/{id}/revoke",
        "/v1/bot/agents/{id}/restore",
        "/v1/bot/quarantine",
        "/v1/bot/mainframe/exchange",
        "/v1/bot/gate/check",
        "/v1/bot/gate/decisions/{id}",
        "/v1/bot/webhooks/github",
        "/v1/bot/triage/notify",
    ):
        assert path in paths, path
    grant = paths["/v1/bot/approvals/{id}/grant"]["post"]
    assert grant["x-token-use"] == "person"
    assert list(route_scopes(grant)) == ["bot:approve"]
    assert paths["/v1/bot/agents/{id}/restore"]["post"]["x-token-use"] == "person"
    webhook = paths["/v1/bot/webhooks/github"]["post"]
    assert webhook["x-pre-auth"] is True and webhook["security"] == []


def test_step_up_assertion_routes_and_the_gate_agent_read():
    paths = SPEC["paths"]
    check = paths["/v1/bot/mainframe/stepup/assertions/check"]["post"]
    assert check["x-token-use"] == "person"
    assert list(route_scopes(check)) == ["bot:approve"]
    assert check["requestBody"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/PasskeyAssertion"
    }
    assert {"400", "429"} <= set(check["responses"])
    recheck = paths["/v1/bot/mainframe/stepup/assertions/recheck"]["post"]
    assert recheck["x-token-use"] == "machine"
    assert list(route_scopes(recheck)) == ["bot:mainframe:read"]
    checked = component_validator("StepUpAssertionChecked")
    checked.validate({"person_id": ORG, "credential_id": "Y3JlZA", "challenge": "Y2hhbA"})
    assert not checked.is_valid({"person_id": ORG, "credential_id": "a+b/", "challenge": "Y2hhbA"})
    rechecked = component_validator("StepUpAssertionRechecked")
    rechecked.validate({"valid": False})
    assert not rechecked.is_valid({"valid": False, "reason": "revoked"})
    read = paths["/v1/bot/agents/{id}"]["get"]
    assert read["security"] == [{"mainframe": ["bot:admin"]}, {"mainframe": ["bot:gate"]}]
    for path, method in (
        ("/v1/bot/agents", "post"),
        ("/v1/bot/agents/{id}/revoke", "post"),
        ("/v1/bot/agents/{id}/restore", "post"),
        ("/v1/bot/quarantine", "post"),
    ):
        assert "bot:gate" not in set(route_scopes(paths[path][method])), path


def test_exchanged_credentials_carry_an_agent_claim_and_no_person_scope():
    validator = component_validator("AccessTokenClaims")
    agent = "6a1f2c3d-0000-4000-8000-000000000009"
    validator.validate(claims(scopes=["bot:job"], agent=agent, exp=1700000300))
    for scope in sorted(NEVER_DELEGABLE):
        assert not validator.is_valid(claims(scopes=[scope], agent=agent)), scope
    assert not validator.is_valid(person(scopes=["bot:job"], agent=agent))
    validator.validate(person(scopes=["bot:approve"], step_up_at=1700000000, exp=1700000300))
    assert not validator.is_valid(person(scopes=["bot:approve"]))
    assert not validator.is_valid(claims(scopes=["bot:approve"]))


def test_approval_and_finding_objects_hold_no_value_and_are_bound_to_a_hash():
    approval = component_validator("Approval")
    sample = {
        "id": ORG,
        "action": "revoke_agent",
        "target": "agent",
        "action_hash": "a" * 64,
        "requester": "machine:6a1f2c3d-0000-4000-8000-000000000003",
        "status": "pending",
        "expires_at": "2026-12-08T00:00:00Z",
        "created_at": "2026-12-08T00:00:00Z",
    }
    approval.validate(sample)
    assert not approval.is_valid({**sample, "action_hash": "short"})
    assert not approval.is_valid({**sample, "value": "x"})
    grant = component_validator("ApprovalGrant")
    grant.validate({"action_hash": "a" * 64, "ceremony_id": ORG, "public_key_credential": {}})
    assert not grant.is_valid({"ceremony_id": ORG, "public_key_credential": {}})
    finding = component_validator("Finding")
    row = {
        "id": ORG,
        "rank": 1,
        "summary": "chain break",
        "cited_event_ids": [JTI],
        "status": "open",
        "created_at": "2026-12-08T00:00:00Z",
    }
    finding.validate(row)
    assert not finding.is_valid({**row, "cited_event_ids": []})
    assert not finding.is_valid({**row, "rank": 0})


def test_every_response_carries_the_audit_event_header():
    for path, _, operation in operations():
        for code, response in operation["responses"].items():
            assert "X-Szejo-Audit-Event" in response["headers"], (path, code)


def test_identity_is_never_a_parameter():
    for path, _, operation in operations():
        for parameter in operation.get("parameters", []):
            assert parameter["name"].lower() not in IDENTITY_HEADERS, path


def secret_valued_properties():
    def walk(owner, node):
        if isinstance(node, dict):
            for name, value in (node.get("properties") or {}).items():
                if isinstance(value, dict):
                    yield owner, name, value
            for value in node.values():
                yield from walk(owner, value)
        elif isinstance(node, list):
            for item in node:
                yield from walk(owner, item)

    for owner, schema in SPEC["components"]["schemas"].items():
        yield from walk(owner, schema)


def test_no_secret_valued_fields_except_the_listed_ones():
    found = set()
    for owner, name, schema in secret_valued_properties():
        if (owner, name) in NOT_SECRET_VALUES:
            assert not schema.get("x-secret-value"), (owner, name)
            continue
        if name.lower() in SECRET_FIELDS or schema.get("x-secret-value"):
            assert (owner, name) in ALLOWED_SECRET_VALUES, (owner, name)
            assert schema.get("x-secret-value") is True, (owner, name)
            found.add((owner, name))
    assert found == ALLOWED_SECRET_VALUES
    for path, item in SPEC["paths"].items():
        for operation in item.values():
            assert not {name.lower() for name in property_names(operation)} & SECRET_FIELDS, path


def schemas_reachable(node, seen=None):
    seen = set() if seen is None else seen
    if isinstance(node, dict):
        target = node.get("$ref", "")
        if target.startswith("#/components/schemas/"):
            name = target.rsplit("/", 1)[1]
            if name not in seen:
                seen.add(name)
                schemas_reachable(SPEC["components"]["schemas"][name], seen)
        for value in node.values():
            schemas_reachable(value, seen)
    elif isinstance(node, list):
        for item in node:
            schemas_reachable(item, seen)
    return seen


def test_secret_values_travel_only_where_listed_and_never_cached():
    secret_owners = {owner for owner, _ in ALLOWED_SECRET_VALUES}
    requests, responses = set(), set()
    for path, _, operation in operations():
        if "requestBody" in operation:
            requests |= schemas_reachable(operation["requestBody"]) & secret_owners
        for response in operation["responses"].values():
            carried = schemas_reachable(response.get("content", {})) & secret_owners
            responses |= carried
            if carried:
                assert "Cache-Control" in response["headers"], path
    assert requests == {"EnrolmentRedeem", "VaultSecretWrite"}
    assert responses == {"AccessToken", "ScopedKeyCreated", "EnrolmentCreated", "VaultSecretValue"}
    for owner in (
        "Error",
        "VaultNameList",
        "VaultWritten",
        "ScopedKey",
        "ScopedKeyList",
        "Jwks",
        "Revocations",
    ):
        assert not schemas_reachable({"$ref": f"#/components/schemas/{owner}"}) & secret_owners, (
            owner
        )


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


def component_validator(name):
    schema = {**SPEC["components"]["schemas"][name], "components": SPEC["components"]}
    return Draft202012Validator(schema)


ORG = "6a1f2c3d-0000-4000-8000-000000000001"
JTI = "6a1f2c3d-0000-4000-8000-000000000002"


def claims(**overrides):
    base = {
        "iss": "https://mainframe.example.com",
        "sub": "machine:6a1f2c3d-0000-4000-8000-000000000003",
        "aud": ["build"],
        "org": ORG,
        "scopes": ["build:sandbox"],
        "jti": JTI,
        "iat": 1700000000,
        "nbf": 1700000000,
        "exp": 1700000900,
        "token_use": "machine",
        "key_id": "abcd1234",
    }
    base.update(overrides)
    return {key: value for key, value in base.items() if value is not None}


def person(**overrides):
    fields = {
        "sub": "person:6a1f2c3d-0000-4000-8000-000000000004",
        "token_use": "person",
        "key_id": None,
        "sid": "s1",
    }
    return claims(**{**fields, **overrides})


def test_access_token_claims_accept_machine_and_person_tokens():
    validator = component_validator("AccessTokenClaims")
    validator.validate(claims())
    validator.validate(person(scopes=["bot:mainframe:session"]))
    validator.validate(person(scopes=["build:approve"], step_up_at=1700000000, exp=1700000300))
    header = component_validator("AccessTokenHeader")
    header.validate({"alg": "EdDSA", "typ": "at+jwt", "kid": "k1"})
    assert not header.is_valid({"alg": "HS256", "typ": "at+jwt", "kid": "k1"})
    assert not header.is_valid({"alg": "EdDSA", "typ": "JWT", "kid": "k1"})


@pytest.mark.parametrize(
    "bad",
    [
        claims(scopes=["build:approve"]),
        claims(scopes=["build:approve"], step_up_at=1700000000),
        person(scopes=["build:approve"]),
        claims(sid="s1"),
        claims(key_id=None),
        claims(sub="person:6a1f2c3d-0000-4000-8000-000000000004"),
        person(key_id="abcd1234"),
        person(sid=None),
        claims(jti=None),
        claims(exp=None),
        claims(token_use="service"),
        claims(aud=["elsewhere"]),
        claims(scopes=["deploy everything"]),
        claims(email="someone@example.com"),
    ],
)
def test_access_token_claims_reject_bad_tokens(bad):
    assert not component_validator("AccessTokenClaims").is_valid(bad)


def test_build_approve_can_never_be_put_on_a_scoped_key():
    validator = component_validator("ScopedKeyCreate")
    validator.validate({"scopes": ["build:sandbox", "bot:vault:read:atlas"]})
    assert not validator.is_valid({"scopes": ["build:approve"]})
    assert not validator.is_valid({"scopes": ["build:sandbox", "build:approve"]})


def test_jwks_holds_public_ed25519_keys_only():
    validator = component_validator("Jwks")
    key = {"kty": "OKP", "crv": "Ed25519", "x": "A" * 43, "kid": "k1", "alg": "EdDSA", "use": "sig"}
    validator.validate({"keys": [key]})
    assert not validator.is_valid({"keys": [{**key, "d": "A" * 43}]})
    assert not validator.is_valid({"keys": [{**key, "kty": "RSA"}]})
    assert not validator.is_valid({"keys": []})


def test_vault_read_takes_a_ref_and_names_never_carry_values():
    read = component_validator("VaultRead")
    read.validate({"ref": "vault://atlas/virustotal#v2"})
    assert not read.is_valid({"ref": "vault://Atlas/key"})
    assert not read.is_valid({"ref": "vault://atlas/virustotal", "value": "x"})
    names = component_validator("VaultNameList")
    entry = {"name": "virustotal", "latest_version": 2, "updated_at": "2026-12-08T00:00:00Z"}
    names.validate({"service": "atlas", "names": [entry]})
    assert not names.is_valid({"service": "atlas", "names": [{**entry, "value": "x"}]})


def contract_event_names():
    names = {event["name"] for event in SPEC["x-events"]}
    for _, _, operation in operations():
        names.add(operation["x-audit-event"])
        if "x-denial-event" in operation:
            names.add(operation["x-denial-event"])
    return names


def test_audit_schema_allows_exactly_the_contract_event_names():
    assert set(AUDIT_SCHEMA["$defs"]["action"]["enum"]) == contract_event_names()
    validator = Draft202012Validator(AUDIT_SCHEMA)
    good = make_event(1, None, "bot.mainframe.token.issued")
    validator.validate(good)
    assert not validator.is_valid({**good, "action": "bot.mainframe.token.minted"})


def test_readme_does_not_restate_the_route_table():
    path = API / "README.md"
    if not path.is_file():
        return
    rows = re.findall(r"^\| `(?:GET|POST|PUT|PATCH|DELETE) /v1/", path.read_text(), re.M)
    assert not rows, "Routes live in api/openapi.json. Delete the route table from api/README.md."


def test_route_less_events_are_named_once_and_never_shadow_a_route():
    route_events = {operation["x-audit-event"] for _, _, operation in operations()}
    extra = [event["name"] for event in SPEC["x-events"]]
    assert len(extra) == len(set(extra))
    for name in extra:
        assert EVENT.fullmatch(name), name
        assert name.split(".")[0] in GROUPS, name
        assert name not in route_events, name


def test_audit_log_schema_wraps_the_event_schema():
    log_schema = json.loads((API / "schemas" / "audit-log.v1.schema.json").read_text())
    Draft202012Validator.check_schema(log_schema)
    first = make_event(1, None, "bot.audit.appended")
    log = {"version": 1, "events": [first]}
    registry = Registry().with_resource(
        "https://example.com/szejo/api/v1/audit-event.v1.schema.json",
        Resource.from_contents(AUDIT_SCHEMA),
    )
    validator = Draft202012Validator(log_schema, registry=registry)
    validator.validate(log)
    assert not validator.is_valid({"version": 2, "events": []})
    assert not validator.is_valid({"version": 1, "events": [{**first, "extra": 1}]})


def test_every_route_scope_is_in_the_catalogue():
    catalogue = set(SPEC["x-scopes"])
    used = {name for _, _, operation in operations() for name in route_scopes(operation)}
    assert used <= catalogue, used - catalogue
    scope = re.compile(SPEC["components"]["schemas"]["Scope"]["pattern"])
    for name in catalogue:
        assert scope.fullmatch(re.sub(r"\{[a-z_]+\}", "example", name)), name


def test_build_scopes_are_group_action():
    build = {name for name in SPEC["x-scopes"] if name.startswith("build:")}
    assert build == {
        "build:read",
        "build:doctor",
        "build:discover",
        "build:sandbox",
        "build:secrets",
        "build:deploy",
        "build:approve",
        "build:llm",
    }
    for name in build:
        assert name.count(":") == 1, name


def test_build_health_is_public_and_logged_not_chained():
    operation = SPEC["paths"]["/v1/build/health"]["get"]
    assert operation["x-public"] is True
    assert operation["security"] == []
    assert operation["x-audit-sink"] == "log"
    assert operation["responses"]["200"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/Health"
    }


def test_build_rejections_have_one_event_and_bodies_have_400_and_422():
    names = [event["name"] for event in SPEC["x-events"]]
    assert names.count("build.request.rejected") == 1
    for path in ("/v1/build/sandboxes", "/v1/build/sandboxes/{id}/exec"):
        assert {"400", "422"} <= set(SPEC["paths"][path]["post"]["responses"])


def test_every_portfolio_changelog_entry_fits_the_contract():
    component_validator("Changelog").validate(PORTFOLIO_CHANGELOG)
    kinds = {entry.get("picture", {}).get("kind") for entry in PORTFOLIO_CHANGELOG["entries"]}
    assert kinds == {None, "shot", "terminal", "card"}


def test_changelog_entry_rejects_what_the_portfolio_never_writes():
    entry = component_validator("ChangelogEntry")
    base = {"date": "2026-12-12", "product": "build", "title": "t", "summary": "s"}
    card = {"kind": "card", "alt": "a", "title": "t", "rows": [["k", "v"]]}
    entry.validate({**base, "tags": ["Deploys"], "picture": card})
    shot = {"kind": "shot", "src": "/changelog/a.webp", "alt": "a", "width": 1, "height": 1}
    entry.validate({**base, "picture": {**shot, "phone": True}})
    for bad in (
        {key: value for key, value in base.items() if key != "title"},
        {**base, "date": "12 Dec 2026"},
        {**base, "product": "portfolio"},
        {**base, "tags": "Deploys"},
        {**base, "author": "sy"},
        {**base, "picture": {**card, "rows": [["k", "v", "extra"]]}},
        {**base, "picture": {**card, "actions": ["Approve"]}},
        {**base, "picture": {**card, "kind": "video"}},
        {**base, "picture": {**shot, "src": "/img/a.webp"}},
        {**base, "picture": {"kind": "terminal", "alt": "a"}},
    ):
        assert not entry.is_valid(bad), bad


def test_changelog_is_one_public_static_file():
    static = [
        (path, method, operation)
        for path, item in SPEC["paths"].items()
        for method, operation in item.items()
        if "x-static" in operation
    ]
    assert [(path, method) for path, method, _ in static] == [("/v1/changelog", "get")]
    operation = static[0][2]
    assert operation["x-static"] == "/v1/changelog.json"
    assert operation["security"] == []
    assert operation["tags"] == ["site"]
    assert set(operation["responses"]) == {"200"}
    schema = operation["responses"]["200"]["content"]["application/json"]["schema"]
    assert schema == {"$ref": "#/components/schemas/Changelog"}
