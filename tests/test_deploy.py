from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from szejo import audit, deploy
from szejo.cli import main
from szejo.clients import register
from szejo.discovery import SzejoPaths
from szejo.server import contract_validator

REPO_ROOT = Path(__file__).resolve().parents[1]
DUMMY = "".join(["gh", "p_", "Zx9Qw3Er7Ty1Ui5Op2As8Df4Gh6Jk0LmNbVc"])
REF = "vault://example/api-token#v1"


def service(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": "example-api",
        "compose_service": "app",
        "address": "svc.example.internal",
        "port": 8080,
        "exposure": "tailnet",
        "routes": [{"prefix": "/"}],
        "egress_allowlist": [
            {"domain": "example.com", "methods": ["GET"], "paths": ["/"], "https_connect": False}
        ],
        "secrets": {"API_TOKEN": REF},
    }
    base.update(overrides)
    return base


def write_services(root: Path, *entries: dict[str, Any]) -> None:
    document = {"version": 1, "services": list(entries)}
    (root / ".szejo" / "service.json").write_text(json.dumps(document), encoding="utf-8")


class FakeCompose:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.volumes = ["data"]
        self.built: list[str] = []
        self.image_version = "1"

    def config(self, _paths: SzejoPaths) -> dict[str, Any]:
        mounts = [{"type": "volume", "source": name, "target": f"/{name}"} for name in self.volumes]
        mounts.append({"type": "bind", "source": str(self.root / "conf"), "target": "/conf"})
        return {
            "name": "demo",
            "services": {
                "app": {"build": {"context": str(self.root / "app")}, "volumes": mounts},
                "hello": {"image": "busybox:1.37.0"},
            },
        }

    def build(self, _paths: SzejoPaths, name: str) -> None:
        self.built.append(name)

    def image_id(self, _paths: SzejoPaths, ref: str) -> str:
        return "sha256:" + hashlib.sha256(f"{ref}@{self.image_version}".encode()).hexdigest()


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "app-repo"
    shutil.copytree(
        REPO_ROOT / ".szejo",
        root / ".szejo",
        ignore=lambda _d, names: [n for n in names if n.startswith("audit")],
    )
    shutil.copy(REPO_ROOT / "szejo-build.docker-compose.yaml", root)
    (root / "app").mkdir()
    (root / "app" / "Dockerfile").write_text("FROM busybox:1.37.0\nCOPY . /srv\n")
    (root / "app" / "main.sh").write_text("echo hello\n")
    write_services(root, service())
    monkeypatch.chdir(root)
    return root


@pytest.fixture
def compose(repo: Path, monkeypatch: pytest.MonkeyPatch) -> FakeCompose:
    fake = FakeCompose(repo)
    monkeypatch.setattr(deploy, "compose_config", fake.config)
    monkeypatch.setattr(deploy, "compose_build", fake.build)
    monkeypatch.setattr(deploy, "image_id", fake.image_id)
    return fake


def paths(root: Path) -> SzejoPaths:
    return SzejoPaths(root=root, szejo_dir=root / ".szejo")


def events(root: Path) -> list[dict[str, Any]]:
    log = audit.resolve_path(root)
    return audit.read_events(log) if log.exists() else []


def test_first_plan_builds_records_the_digest_and_matches_the_contract(
    repo: Path, compose: FakeCompose
) -> None:
    plan = deploy.plan("example-api", paths(repo))
    assert compose.built == ["app"]
    assert plan["action"] == "create"
    assert plan["image"] == {
        "ref": "demo-app",
        "digest": compose.image_id(paths(repo), "demo-app"),
        "built": True,
    }
    assert plan["services"][0]["volumes"] == ["data"]
    assert plan["secrets"] == [{"name": "API_TOKEN", "ref": REF}]
    assert plan["destructive"] is False
    assert plan["scan"] == {"tool": "gitleaks", "paths": ["app"], "clean": True}
    assert plan["plan_hash"] == deploy.plan_hash(plan)
    contract_validator("DeployPlan").validate(plan)
    written = json.loads((repo / ".szejo" / "deploys" / f"{plan['id']}.json").read_text())
    assert written == plan
    [event] = events(repo)
    assert event["action"] == "build.deploy.proposed"
    assert event["data"]["plan_hash"] == plan["plan_hash"]
    assert event["data"]["image_digest"] == plan["image"]["digest"]
    assert audit.verify(audit.resolve_path(repo)).ok


def test_registered_and_same_digest_is_unchanged(repo: Path, compose: FakeCompose) -> None:
    deploy.plan("example-api", paths(repo))
    register(paths(repo), "example-api")
    assert deploy.plan("example-api", paths(repo))["action"] == "unchanged"
    compose.image_version = "2"
    assert deploy.plan("example-api", paths(repo))["action"] == "update"


def test_going_public_is_destructive_and_egress_changes_are_listed(
    repo: Path, compose: FakeCompose
) -> None:
    deploy.plan("example-api", paths(repo))
    register(paths(repo), "example-api")
    write_services(
        repo,
        service(
            exposure="public",
            egress_allowlist=[
                {
                    "domain": "api.example.com",
                    "methods": ["POST"],
                    "paths": ["/v1"],
                    "https_connect": False,
                }
            ],
        ),
    )
    plan = deploy.plan("example-api", paths(repo))
    assert plan["action"] == "update"
    assert plan["exposure_change"] == {"from": "tailnet", "to": "public"}
    assert plan["destructive"] is True
    assert plan["destructive_reasons"] == ["public exposure change: tailnet -> public"]
    assert [rule["domain"] for rule in plan["egress_changes"]["added"]] == ["api.example.com"]
    assert [rule["domain"] for rule in plan["egress_changes"]["removed"]] == ["example.com"]


def test_new_public_service_is_destructive(repo: Path, compose: FakeCompose) -> None:
    write_services(repo, service(exposure="public"))
    plan = deploy.plan("example-api", paths(repo))
    assert plan["exposure_change"] == {"from": None, "to": "public"}
    assert plan["destructive"] is True


def test_removing_a_volume_is_destructive(repo: Path, compose: FakeCompose) -> None:
    deploy.plan("example-api", paths(repo))
    compose.volumes = []
    plan = deploy.plan("example-api", paths(repo))
    assert plan["services"][0]["volumes_removed"] == ["data"]
    assert plan["destructive_reasons"] == ["volume data is removed"]


def test_deleting_a_service_is_destructive_and_builds_nothing(
    repo: Path, compose: FakeCompose
) -> None:
    deploy.plan("example-api", paths(repo))
    register(paths(repo), "example-api")
    compose.built.clear()
    other = service(id="example-other", compose_service="hello", secrets=None)
    write_services(repo, {k: v for k, v in other.items() if v is not None})
    plan = deploy.plan("example-api", paths(repo))
    assert compose.built == []
    assert plan["action"] == "delete"
    assert plan["image"] == {"ref": None, "digest": None, "built": False}
    assert plan["services"][0]["volumes_removed"] == ["data"]
    assert plan["destructive_reasons"] == [
        "service example-api is deleted",
        "volume data is removed",
    ]
    assert plan["exposure_change"] == {"from": "tailnet", "to": None}
    contract_validator("DeployPlan").validate(plan)


@pytest.mark.parametrize("where", [".env", "app/.env.local", "app/config.txt"])
def test_secrets_scan_blocks_the_plan_and_names_only_the_file(
    repo: Path, compose: FakeCompose, capsys: pytest.CaptureFixture[str], where: str
) -> None:
    (repo / where).write_text(f"GITHUB_TOKEN={DUMMY}\n", encoding="utf-8")
    assert main(["deploy", "example-api", "--plan"]) == 1
    err = capsys.readouterr().err
    assert where in err and "github-pat" in err
    assert DUMMY not in err
    assert compose.built == []
    assert not (repo / ".szejo" / "deploys").exists()
    [event] = events(repo)
    assert event["action"] == "build.deploy.blocked"
    assert event["data"]["findings"] == [{"file": where, "line": 1, "rule": "github-pat"}]
    assert DUMMY not in json.dumps(event)


def test_scan_ignores_no_gitleaksignore_entries(repo: Path, compose: FakeCompose) -> None:
    (repo / ".env").write_text(f"GITHUB_TOKEN={DUMMY}\n", encoding="utf-8")
    (repo / ".gitleaksignore").write_text(".env:github-pat:1\n", encoding="utf-8")
    with pytest.raises(deploy.DeployBlocked):
        deploy.plan("example-api", paths(repo))


def test_no_plan_field_holds_a_value(repo: Path, compose: FakeCompose) -> None:
    plan = deploy.plan("example-api", paths(repo))
    assert audit.redact(plan) == plan
    for item in plan["secrets"]:
        assert set(item) == {"name", "ref"}
        assert item["ref"].startswith("vault://")
    text = json.dumps(plan)
    assert "dummy-not-a-real" not in text
    assert DUMMY not in text


def test_without_gitleaks_the_plan_is_refused(
    repo: Path, compose: FakeCompose, monkeypatch: pytest.MonkeyPatch
) -> None:
    def missing() -> str:
        raise deploy.DeployError("gitleaks not found: run make gate once to install it")

    monkeypatch.setattr(deploy, "gitleaks_binary", missing)
    with pytest.raises(deploy.DeployError, match="gitleaks not found"):
        deploy.plan("example-api", paths(repo))
    assert compose.built == []


def test_unknown_service_and_missing_compose_service(repo: Path, compose: FakeCompose) -> None:
    with pytest.raises(deploy.UnknownService):
        deploy.plan("nope", paths(repo))
    write_services(repo, service(compose_service="missing"))
    with pytest.raises(deploy.DeployError, match="no compose service 'missing'"):
        deploy.plan("example-api", paths(repo))


def test_cli_prints_the_plan_and_json(
    repo: Path, compose: FakeCompose, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["deploy", "example-api", "--plan"]) == 0
    out = capsys.readouterr().out
    assert "for example-api: create" in out
    assert "nothing was changed in production" in out
    assert main(["deploy", "example-api", "--plan", "--json"]) == 0
    plan = json.loads(capsys.readouterr().out)
    contract_validator("DeployPlan").validate(plan)
    assert main(["deploy", "example-api"]) == 1
    assert "approval required: run szejo approve dp-" in capsys.readouterr().err


def test_doctor_accepts_compose_service(repo: Path) -> None:
    assert main(["doctor"]) == 0


@pytest.mark.docker
def test_real_compose_build_records_the_local_image_id(repo: Path) -> None:
    if (
        shutil.which("docker") is None
        or subprocess.run(["docker", "info"], capture_output=True, check=False).returncode
    ):
        pytest.skip("docker unavailable: inconclusive (cloud)")
    (repo / "szejo-build.docker-compose.yaml").write_text(
        "name: szejo-deploy-test\nservices:\n  app:\n    build: ./app\n", encoding="utf-8"
    )
    plan = deploy.plan("example-api", paths(repo))
    inspect = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Id}}", plan["image"]["ref"]],
        capture_output=True,
        text=True,
        check=True,
    )
    assert plan["image"]["digest"] == inspect.stdout.strip()
