from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

import mainframe_fixture as mf
from szejo import audit, deploy, gate, release_key, server
from szejo.approve_cli import cmd_apply
from szejo.discovery import SzejoPaths
from test_deploy import FakeCompose, compose, paths, repo  # noqa: F401


class FakeUp:
    def __init__(self) -> None:
        self.ups: list[list[str]] = []
        self.removes: list[list[str]] = []
        self.restores: list[tuple[list[str], str, str]] = []
        self.fail = False

    def up(self, _paths: SzejoPaths, names: list[str]) -> None:
        if self.fail:
            raise deploy.DeployError("compose up failed")
        self.ups.append(names)

    def remove(self, _paths: SzejoPaths, names: list[str]) -> None:
        self.removes.append(names)

    def restore(self, _paths: SzejoPaths, names: list[str], ref: str, digest: str) -> None:
        self.restores.append((names, ref, digest))


class Api:
    def __init__(self, base: str, root: Path) -> None:
        self.base = base
        self.root = root

    def post(self, path: str, token: str, body: Any = None) -> tuple[int, dict[str, Any]]:
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(self.base + path, data=data, method="POST")
        request.add_header("Authorization", f"Bearer {token}")
        request.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def events(self) -> list[dict[str, Any]]:
        return audit.read_events(audit.resolve_path(self.root))


def person(*scopes: str, step_up: bool = True) -> str:
    base = mf.claims()
    extra = {"step_up_at": base["iat"]} if step_up else {}
    lifetime = 300 if "build:approve" in scopes else 600
    return mf.mint(mf.person_claims(scopes=list(scopes), exp=base["iat"] + lifetime, **extra))


def machine(*scopes: str) -> str:
    return mf.mint(mf.claims(scopes=list(scopes)))


@pytest.fixture
def key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "keys" / "release.pem"
    monkeypatch.setenv(release_key.KEY_ENV, str(path))
    monkeypatch.delenv(release_key.PUBKEY_ENV, raising=False)
    return path


@pytest.fixture
def fake_up() -> FakeUp:
    return FakeUp()


@pytest.fixture
def health() -> FakeHealth:
    return FakeHealth()


@pytest.fixture
def api(
    repo: Path,  # noqa: F811
    compose: FakeCompose,  # noqa: F811
    key: Path,
    fake_up: FakeUp,
    health: FakeHealth,
) -> Iterator[Api]:
    release_key.generate(paths(repo))
    service = server.Service(paths(repo), mf.verifier(), server.Settings(port=0), fake_up, health)
    httpd = server.make_server(service, "127.0.0.1", 0, allow_non_loopback=False)
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05})
    thread.start()
    try:
        yield Api(f"http://127.0.0.1:{httpd.server_address[1]}", repo)
    finally:
        httpd.shutdown()
        thread.join()
        httpd.server_close()


def propose(root: Path) -> dict[str, Any]:
    return deploy.plan("example-api", paths(root))


def approve_body(plan: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {"plan_hash": plan["plan_hash"], **extra}


def actions(api: Api) -> list[str]:
    return [event["action"] for event in api.events()]


def test_proposed_plan_never_applies(api: Api, repo: Path, fake_up: FakeUp) -> None:  # noqa: F811
    plan = propose(repo)
    status, payload = api.post(f"/v1/build/deploys/{plan['id']}/apply", machine("build:deploy"))
    assert status == 409
    assert payload["error"]["code"] == "not_approved"
    assert fake_up.ups == []
    assert actions(api)[-1] == "build.deploy.blocked"
    assert audit.verify(audit.resolve_path(repo)).ok


def test_propose_approve_apply_is_audited_and_chained(
    api: Api,
    repo: Path,  # noqa: F811
    fake_up: FakeUp,
) -> None:
    plan = propose(repo)
    status, record = api.post(
        f"/v1/build/deploys/{plan['id']}/approve",
        person("build:approve"),
        approve_body(plan),
    )
    assert status == 200, record
    assert record["status"] == "approved"
    assert record["approved_by"] == mf.PERSON
    assert record["signature_key_id"].startswith("rk-")
    status, record = api.post(f"/v1/build/deploys/{plan['id']}/apply", machine("build:deploy"))
    assert status == 200, record
    assert record["status"] == "applied"
    assert fake_up.ups == [["app"]]
    assert actions(api) == [
        "build.deploy.proposed",
        "build.deploy.approved",
        "build.release.signed",
        "build.deploy.applied",
        "build.release.healthy",
    ]
    assert audit.verify(audit.resolve_path(repo)).ok
    approved = api.events()[1]
    assert approved["data"]["actor"]["subject"] == mf.PERSON


def test_agent_token_cannot_approve_and_is_audited(
    api: Api,
    repo: Path,  # noqa: F811
) -> None:
    plan = propose(repo)
    path = f"/v1/build/deploys/{plan['id']}/approve"
    short = mf.mint(mf.claims(scopes=["build:approve"], exp=mf.claims()["iat"] + 300))
    status, _ = api.post(path, short, approve_body(plan))
    assert status in (401, 403)
    status, _ = api.post(path, machine("build:approve"), approve_body(plan))
    assert status in (401, 403)
    status, _ = api.post(path, machine("build:deploy"), approve_body(plan))
    assert status == 403
    status, _ = api.post(path, person("build:deploy"), approve_body(plan))
    assert status == 403
    assert actions(api)[-4:] == ["build.auth.denied"] * 4
    assert gate.load_state(paths(repo), plan["id"])["status"] == "proposed"


def test_approval_without_step_up_is_refused(
    api: Api,
    repo: Path,  # noqa: F811
) -> None:
    plan = propose(repo)
    status, payload = api.post(
        f"/v1/build/deploys/{plan['id']}/approve",
        person("build:approve", step_up=False),
        approve_body(plan),
    )
    assert status in (401, 403)
    assert actions(api)[-1] == "build.auth.denied"


def test_plan_tampered_after_approval_is_refused(
    api: Api,
    repo: Path,  # noqa: F811
    fake_up: FakeUp,
) -> None:
    plan = propose(repo)
    api.post(f"/v1/build/deploys/{plan['id']}/approve", person("build:approve"), approve_body(plan))
    path = repo / ".szejo" / "deploys" / f"{plan['id']}.json"
    changed = json.loads(path.read_text())
    changed["secrets"] = []
    path.write_text(json.dumps(changed))
    status, payload = api.post(f"/v1/build/deploys/{plan['id']}/apply", machine("build:deploy"))
    assert status == 409
    assert payload["error"]["code"] == "plan_changed"
    assert fake_up.ups == []
    assert actions(api)[-1] == "build.deploy.blocked"


def test_wrong_hash_is_refused_at_approval(
    api: Api,
    repo: Path,  # noqa: F811
) -> None:
    plan = propose(repo)
    status, payload = api.post(
        f"/v1/build/deploys/{plan['id']}/approve",
        person("build:approve"),
        {"plan_hash": "0" * 64},
    )
    assert status == 409
    assert payload["error"]["code"] == "plan_hash_mismatch"


def test_bad_or_missing_signature_is_refused(
    api: Api,
    repo: Path,  # noqa: F811
    fake_up: FakeUp,
) -> None:
    plan = propose(repo)
    api.post(f"/v1/build/deploys/{plan['id']}/approve", person("build:approve"), approve_body(plan))
    state = gate.load_state(paths(repo), plan["id"])
    gate.save_state(paths(repo), plan["id"], {**state, "signature": "AAAA"})
    status, payload = api.post(f"/v1/build/deploys/{plan['id']}/apply", machine("build:deploy"))
    assert (status, payload["error"]["code"]) == (409, "bad_signature")
    gate.save_state(paths(repo), plan["id"], {**state, "signature": None})
    status, payload = api.post(f"/v1/build/deploys/{plan['id']}/apply", machine("build:deploy"))
    assert (status, payload["error"]["code"]) == (409, "unsigned")
    assert fake_up.ups == []


def test_changed_image_is_refused(
    api: Api,
    repo: Path,  # noqa: F811
    compose: FakeCompose,  # noqa: F811
    fake_up: FakeUp,
) -> None:
    plan = propose(repo)
    api.post(f"/v1/build/deploys/{plan['id']}/approve", person("build:approve"), approve_body(plan))
    compose.image_version = "2"
    status, payload = api.post(f"/v1/build/deploys/{plan['id']}/apply", machine("build:deploy"))
    assert (status, payload["error"]["code"]) == (409, "image_changed")
    assert fake_up.ups == []


def test_destructive_plan_needs_the_second_confirmation(
    api: Api,
    repo: Path,  # noqa: F811
) -> None:
    from test_deploy import service, write_services

    propose(repo)
    deploy_paths = paths(repo)
    from szejo.clients import register

    register(deploy_paths, "example-api")
    write_services(repo, service(exposure="public"))
    plan = propose(repo)
    assert plan["destructive"]
    path = f"/v1/build/deploys/{plan['id']}/approve"
    status, payload = api.post(path, person("build:approve"), approve_body(plan))
    assert (status, payload["error"]["code"]) == (422, "confirm_destructive_required")
    status, record = api.post(
        path, person("build:approve"), approve_body(plan, confirm_destructive=True)
    )
    assert (status, record["status"]) == (200, "approved")


def test_rejected_plan_can_never_apply(
    api: Api,
    repo: Path,  # noqa: F811
    fake_up: FakeUp,
) -> None:
    plan = propose(repo)
    status, record = api.post(
        f"/v1/build/deploys/{plan['id']}/reject", person("build:approve"), {"reason": "no"}
    )
    assert (status, record["status"]) == (200, "rejected")
    status, _ = api.post(f"/v1/build/deploys/{plan['id']}/apply", machine("build:deploy"))
    assert status == 409
    status, _ = api.post(
        f"/v1/build/deploys/{plan['id']}/approve", person("build:approve"), approve_body(plan)
    )
    assert status == 409
    assert fake_up.ups == []


def test_unknown_and_malformed_ids_are_404(api: Api) -> None:
    for deploy_id in ("dp-000000000000", "nope"):
        status, _ = api.post(f"/v1/build/deploys/{deploy_id}/apply", machine("build:deploy"))
        assert status == 404


def test_compose_failure_marks_failed_and_audits_blocked(
    api: Api,
    repo: Path,  # noqa: F811
    fake_up: FakeUp,
) -> None:
    plan = propose(repo)
    api.post(f"/v1/build/deploys/{plan['id']}/approve", person("build:approve"), approve_body(plan))
    fake_up.fail = True
    status, payload = api.post(f"/v1/build/deploys/{plan['id']}/apply", machine("build:deploy"))
    assert (status, payload["error"]["code"]) == (500, "apply_failed")
    assert gate.load_state(paths(repo), plan["id"])["status"] == "failed"
    assert actions(api)[-1] == "build.deploy.blocked"


def test_cli_apply_needs_approval_first(
    repo: Path,  # noqa: F811
    compose: FakeCompose,  # noqa: F811
    key: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    plan = propose(repo)
    assert cmd_apply("example-api") == 1
    assert f"approval required: run szejo approve {plan['id']}" in capsys.readouterr().err


def test_key_file_is_private_and_a_loose_key_is_refused(
    repo: Path,  # noqa: F811
    key: Path,
) -> None:
    release_key.generate(paths(repo))
    assert key.stat().st_mode & 0o777 == 0o600
    key.chmod(0o644)
    with pytest.raises(release_key.ReleaseKeyError):
        release_key.sign(paths(repo), "a" * 64, None)
    with pytest.raises(release_key.ReleaseKeyError):
        release_key.generate(paths(repo))


class FakeHealth:
    def __init__(self) -> None:
        self.results: list[tuple[bool, str]] = []
        self.calls = 0

    def wait(self, _paths: SzejoPaths, _service_id: str) -> tuple[bool, str]:
        self.calls += 1
        return self.results.pop(0) if self.results else (True, "healthy")


def release_one(api: Api, root: Path, compose: FakeCompose) -> dict[str, Any]:  # noqa: F811
    from szejo.clients import register

    plan = deploy.plan("example-api", paths(root))
    status, _ = api.post(
        f"/v1/build/deploys/{plan['id']}/approve", person("build:approve"), approve_body(plan)
    )
    assert status == 200
    status, record = api.post(f"/v1/build/deploys/{plan['id']}/apply", machine("build:deploy"))
    assert status == 200, record
    register(paths(root), "example-api")
    return record


def second_release(api: Api, root: Path, compose: FakeCompose) -> dict[str, Any]:  # noqa: F811
    compose.image_version = "2"
    return release_one(api, root, compose)


def test_healthy_release_is_kept_and_audited(
    api: Api,
    repo: Path,  # noqa: F811
    compose: FakeCompose,  # noqa: F811
) -> None:
    record = release_one(api, repo, compose)
    assert record["status"] == "applied"
    assert record["health"] == "healthy"
    assert "build.release.healthy" in actions(api)
    [item] = json.loads((repo / ".szejo" / "releases.json").read_text())["releases"]
    assert item["status"] == "current"
    assert item["image_digest"] == record["image_digest"]


def test_failing_health_reverts_to_the_last_good_release(
    api: Api,
    repo: Path,  # noqa: F811
    compose: FakeCompose,  # noqa: F811
    fake_up: FakeUp,
    health: FakeHealth,
) -> None:
    first = release_one(api, repo, compose)
    health.results = [(False, "status 503")]
    record = second_release(api, repo, compose)
    assert record["status"] == "rolled_back"
    assert record["health"] == "rolled_back"
    assert "status 503" in record["reason"]
    assert fake_up.restores == [(["app"], "demo-app", first["image_digest"])]
    rolled = [e for e in api.events() if e["action"] == "build.release.rolled_back"]
    assert len(rolled) == 1
    assert rolled[0]["data"]["automatic"] is True
    assert rolled[0]["data"]["to_digest"] == first["image_digest"]
    assert audit.verify(audit.resolve_path(repo)).ok
    releases = json.loads((repo / ".szejo" / "releases.json").read_text())["releases"]
    assert [item["status"] for item in releases] == ["restored", "rolled_back"]


def test_first_release_has_no_previous_and_is_not_invented(
    api: Api,
    repo: Path,  # noqa: F811
    compose: FakeCompose,  # noqa: F811
    fake_up: FakeUp,
    health: FakeHealth,
) -> None:
    health.results = [(False, "unreachable")]
    record = release_one(api, repo, compose)
    assert record["status"] == "applied"
    assert "no previous release" in record["reason"]
    assert fake_up.restores == []
    status, payload = api.post(
        f"/v1/build/deploys/{record['id']}/rollback", machine("build:deploy")
    )
    assert (status, payload["error"]["code"]) == (409, "no_previous_release")


def test_manual_rollback_is_audited_and_needs_no_approval(
    api: Api,
    repo: Path,  # noqa: F811
    compose: FakeCompose,  # noqa: F811
    fake_up: FakeUp,
) -> None:
    first = release_one(api, repo, compose)
    second = second_release(api, repo, compose)
    status, record = api.post(f"/v1/build/deploys/{second['id']}/rollback", machine("build:deploy"))
    assert status == 200, record
    assert record["status"] == "rolled_back"
    assert fake_up.restores[-1][2] == first["image_digest"]
    last = api.events()[-1]
    assert last["action"] == "build.release.rolled_back"
    assert last["data"]["automatic"] is False
    status, payload = api.post(
        f"/v1/build/deploys/{second['id']}/rollback", machine("build:deploy")
    )
    assert (status, payload["error"]["code"]) == (409, "not_applied")


def test_rollback_needs_the_scope(
    api: Api,
    repo: Path,  # noqa: F811
    compose: FakeCompose,  # noqa: F811
) -> None:
    record = release_one(api, repo, compose)
    status, _ = api.post(f"/v1/build/deploys/{record['id']}/rollback", machine("build:sandbox"))
    assert status == 403
    assert actions(api)[-1] == "build.auth.denied"


def test_previous_release_with_a_bad_signature_is_not_restored(
    api: Api,
    repo: Path,  # noqa: F811
    compose: FakeCompose,  # noqa: F811
    fake_up: FakeUp,
) -> None:
    release_one(api, repo, compose)
    second = second_release(api, repo, compose)
    path = repo / ".szejo" / "releases.json"
    document = json.loads(path.read_text())
    document["releases"][0]["signature"] = "AAAA"
    path.write_text(json.dumps(document))
    status, payload = api.post(
        f"/v1/build/deploys/{second['id']}/rollback", machine("build:deploy")
    )
    assert (status, payload["error"]["code"]) == (409, "previous_unsigned")
    assert fake_up.restores == []
