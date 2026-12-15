from __future__ import annotations

import json
import re
import shutil
import threading
import urllib.error
import urllib.request
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

import mainframe_fixture as mf
from szejo import apps, audit, builder, hostconfig, metrics, production, server
from szejo.discovery import SzejoPaths, find_szejo_paths
from szejo.hostconfig import HostConfig
from szejo.schemautil import atomic_write_text, dumps_json

ROOT = Path(__file__).resolve().parents[1]
UI = ROOT / "ui"
SYNCED = UI / "szejo-ui"
LIVE, KEPT, READY, WAITING, BLOCKED = "a" * 40, "b" * 40, "c" * 40, "d" * 40, "e" * 40
SEEN = "2026-12-12T21:58:00Z"
STYLESHEETS = [
    "/szejo-ui/fonts/inter-tight.css",
    "/szejo-ui/tokens.css",
    "/console.css",
    "/szejo-ui/szejo.css",
]


def token(*scopes: str) -> str:
    return mf.mint(mf.claims(scopes=list(scopes)))


class Client:
    def __init__(self, base: str, log: Path) -> None:
        self.base = base
        self.log = log

    def get(
        self, path: str, *, token: str | None = None, method: str = "GET"
    ) -> tuple[int, dict[str, str], bytes]:
        request = urllib.request.Request(self.base + path, method=method)
        if token:
            request.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return response.status, dict(response.headers), response.read()
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read()

    def events(self) -> list[dict[str, Any]]:
        return audit.read_events(self.log) if self.log.exists() else []


@pytest.fixture
def paths(tmp_path: Path) -> SzejoPaths:
    root = tmp_path / "host"
    root.mkdir()
    shutil.copytree(ROOT / ".szejo" / "schemas", root / ".szejo" / "schemas")
    return find_szejo_paths(root)


@pytest.fixture
def client(paths: SzejoPaths) -> Iterator[Client]:
    service = server.Service(paths, mf.verifier(), server.Settings(port=0))
    service.probe = lambda url, host: 200 if host == "shop.build.example.internal" else 0
    httpd = server.make_server(service, "127.0.0.1", 0, allow_non_loopback=False)
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05})
    thread.start()
    try:
        yield Client(f"http://127.0.0.1:{httpd.server_address[1]}", audit.resolve_path(paths.root))
    finally:
        httpd.shutdown()
        thread.join()
        httpd.server_close()


def _seed(paths: SzejoPaths) -> None:
    hostconfig.save(paths, HostConfig(suffix="build.example.internal", listen="127.0.0.1"))
    app = apps.App(name="shop", repo="octo/shop", production_branch="main")
    atomic_write_text(apps.apps_dir(paths) / "shop.json", dumps_json(app.document()))

    def built(commit: str, status: str = "built") -> dict[str, Any]:
        return {"commit": commit, "status": status, "seconds": 41}

    branches = {
        "main": {"commit": LIVE, "seen_at": SEEN, "label": "main", "build": built(LIVE)},
        "new-login": {
            "commit": READY,
            "seen_at": SEEN,
            "label": "new-login",
            "build": built(READY),
            "preview": {"commit": READY, "status": "healthy"},
        },
        "fix-cart": {"commit": WAITING, "seen_at": SEEN, "label": "fix-cart"},
        "local-config": {
            "commit": BLOCKED,
            "seen_at": SEEN,
            "label": "local-config",
            "build": built(BLOCKED, "blocked"),
        },
    }
    atomic_write_text(
        apps.state_path(paths, "shop"),
        dumps_json({"version": 1, "checked_at": SEEN, "branches": branches}),
    )
    log = [f"step {n}" for n in range(60)] + ["secret scan: nothing found"]
    atomic_write_text(builder.log_path(paths, "shop", READY), "\n".join(log) + "\n")
    for commit, message, author in (
        (LIVE, "Ship the new checkout", "Sze Yan"),
        (READY, "Sign in with a passkey", "Sze Yan"),
    ):
        about = {"message": message, "author": author}
        atomic_write_text(builder.about_path(paths, "shop", commit), dumps_json(about))

    def release(commit: str, at: str) -> dict[str, Any]:
        project = production.project_name("shop", commit)
        return {"commit": commit, "branch": "main", "project": project, "promoted_at": at}

    production.save(
        paths,
        "shop",
        {
            "current": release(LIVE, "2026-12-12T20:41:00Z"),
            "previous": [release(KEPT, "2026-12-10T18:02:00Z")],
        },
    )
    project = production.project_name("shop", LIVE)
    now = datetime.now(UTC)
    for minutes, total, errors in ((40, 100, 0), (1, 300, 2)):
        buckets = {"10": total // 2, "100": total, "+Inf": total}
        text = "\n".join(
            [f'envoy_cluster_upstream_rq_total{{envoy_cluster_name="{project}"}} {total}']
            + [
                "envoy_cluster_upstream_rq_xx"
                f'{{envoy_response_code_class="5",envoy_cluster_name="{project}"}} {errors}'
            ]
            + [
                f'envoy_cluster_upstream_rq_time_bucket{{envoy_cluster_name="{project}",le="{le}"}}'
                f" {count}"
                for le, count in buckets.items()
            ]
        )
        metrics.sample(
            paths,
            fetch=lambda t=text: t,
            stats=dict,
            now=lambda m=minutes: now - timedelta(minutes=m),
        )


def _apps(client: Client) -> dict[str, Any]:
    status, head, body = client.get("/v1/build/apps", token=token("build:read"))
    assert status == 200, body
    payload = json.loads(body)
    assert not list(server.contract_validator("ConsoleApps").iter_errors(payload))
    assert head["X-Szejo-Audit-Event"] == client.events()[-1]["event_id"]
    return payload


def test_apps_read_is_empty_before_any_app_is_added(client: Client) -> None:
    assert _apps(client) == {"apps": []}
    event = client.events()[-1]
    assert event["action"] == "build.apps.listed"
    assert event["data"]["apps"] == 0
    assert event["data"]["actor"]["subject"] == mf.MACHINE


def test_apps_read_shows_what_build_knows_about_each_app(paths: SzejoPaths, client: Client) -> None:
    _seed(paths)
    (shop,) = _apps(client)["apps"]
    assert shop["address"] == "http://shop.build.example.internal"
    assert shop["live"] == {
        "commit": LIVE,
        "message": "Ship the new checkout",
        "author": "Sze Yan",
        "branch": "main",
        "promoted_at": "2026-12-12T20:41:00Z",
    }
    assert shop["up"] is True
    assert [entry["commit"] for entry in shop["kept"]] == [KEPT]
    assert (shop["kept"][0]["message"], shop["kept"][0]["author"]) == (None, None)
    assert shop["health"] == {"hours": 24, "requests": 200, "error_rate": 1.0, "p95_ms": 91.0}
    rows = {row["branch"]: row for row in shop["branches"]}
    assert [row["branch"] for row in shop["branches"]] == [
        "main",
        "fix-cart",
        "local-config",
        "new-login",
    ]
    assert (rows["fix-cart"]["build"], rows["fix-cart"]["build_seconds"]) == ("waiting", None)
    assert rows["local-config"]["build"] == "blocked"
    assert rows["local-config"]["preview"] is None
    ready = rows["new-login"]
    assert (ready["build"], ready["preview"]) == ("built", "healthy")
    assert ready["preview_address"] == "http://new-login.shop.build.example.internal"
    assert (ready["message"], ready["author"]) == ("Sign in with a passkey", "Sze Yan")
    assert rows["fix-cart"]["message"] is None
    assert len(ready["log"]) == 40
    assert ready["log"][-1] == "secret scan: nothing found"
    assert rows["main"]["log"] == []
    assert client.events()[-1]["data"]["apps"] == 1
    assert audit.verify(client.log).ok


def test_apps_read_says_production_is_down_when_health_does_not_answer(
    paths: SzejoPaths, client: Client
) -> None:
    _seed(paths)
    hostconfig.save(paths, HostConfig(suffix="other.example.internal", listen="127.0.0.1"))
    (shop,) = _apps(client)["apps"]
    assert shop["up"] is False


def test_apps_read_needs_build_read(paths: SzejoPaths, client: Client) -> None:
    _seed(paths)
    status, _, body = client.get("/v1/build/apps", token=token("build:deploy"))
    assert status == 403
    assert json.loads(body)["error"]["code"] == "insufficient_scope"
    status, _, _ = client.get("/v1/build/apps")
    assert status == 401
    assert [e["action"] for e in client.events()] == ["build.auth.denied"] * 2


def test_console_files_are_served_without_a_token_or_an_audit_event(client: Client) -> None:
    status, head, body = client.get("/")
    assert status == 200
    assert head["Content-Type"] == "text/html; charset=utf-8"
    assert body == (UI / "index.html").read_bytes()
    policy = head["Content-Security-Policy"]
    assert "default-src 'none'" in policy
    assert "script-src 'self'" in policy
    assert "connect-src 'self'" in policy
    assert head["X-Content-Type-Options"] == "nosniff"
    for path, kind in (
        ("/console.js", "text/javascript; charset=utf-8"),
        ("/console.css", "text/css; charset=utf-8"),
        ("/szejo-ui/szejo.css", "text/css; charset=utf-8"),
        ("/szejo-ui/fonts/files/inter-tight-latin-wght-normal.woff2", "font/woff2"),
    ):
        status, head, body = client.get(path)
        assert (status, head["Content-Type"]) == (200, kind), path
        assert body == (UI / path.lstrip("/")).read_bytes()
    status, head, body = client.get("/", method="HEAD")
    assert (status, body) == (200, b"")
    assert client.events() == []


@pytest.mark.parametrize(
    "path",
    ["/index.html", "/szejo-ui/MANIFEST", "/../Makefile", "/%2e%2e/Makefile", "/ui/console.js"],
)
def test_only_the_console_files_are_served(client: Client, path: str) -> None:
    status, _, body = client.get(path)
    assert status == 404
    assert json.loads(body)["error"]["code"] == "not_found"


def _classes(css: str) -> set[str]:
    return set(re.findall(r"\.([a-z][a-z0-9_-]*)", re.sub(r"url\([^)]*\)", "", css)))


def test_page_uses_only_the_synced_look_and_its_own_layout() -> None:
    page = (UI / "index.html").read_text()
    layout = (UI / "console.css").read_text()
    script = (UI / "console.js").read_text()
    links = re.findall(r'<link rel="stylesheet" href="([^"]+)">', page)
    assert links == STYLESHEETS
    assert re.findall(r'<script[^>]*src="([^"]+)"', page) == ["/console.js"]
    assert "style=" not in page
    assert not re.search(r"https?://", page + layout + script)
    defined = _classes((SYNCED / "szejo.css").read_text()) | _classes(layout)
    used = {name for attr in re.findall(r'class="([^"]+)"', page) for name in attr.split()}
    used |= set(re.findall(r"'((?:sz|tint)-[a-z_-]+)'", script))
    assert used <= defined, used - defined
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b|\b(?:rgba?|hsla?|oklch|oklab|lab|lch)\(", layout)
    assert set(re.findall(r"font-family:\s*([^;}]+)", layout)) <= {"var(--font)"}


def test_every_template_and_slot_the_script_fills_is_on_the_page() -> None:
    page = (UI / "index.html").read_text()
    script = (UI / "console.js").read_text()
    templates = set(re.findall(r"tpl\('([a-z-]+)'\)", script))
    slots = set(re.findall(r"(?:put|slot)\(\w+, '([a-z-]+)'", script))
    ids = set(re.findall(r'id="([a-z-]+)"', page))
    assert templates and slots
    assert {f"t-{name}" for name in templates} <= ids
    assert slots <= set(re.findall(r'data-slot="([a-z-]+)"', page))
    assert set(re.findall(r"byId\('([a-z-]+)'\)", script)) <= ids


BOT_ROUTES = {
    "approvals": "botApprovalList",
    "findings": "botFindingList",
    "audit": "botAuditVerify",
}


def _object(script: str, name: str) -> str:
    found = re.search(rf"const {name} = \{{(.*?)\}};", script, re.S)
    assert found, f"{name} is missing from console.js"
    return found.group(1)


def test_security_reads_only_bot_routes_the_contract_lists() -> None:
    script = (UI / "console.js").read_text()
    reads = dict(re.findall(r"(\w+): '([^']+)'", _object(script, "BOT_READS")))
    scopes = dict(re.findall(r"(\w+): '([^']+)'", _object(script, "BOT_SCOPES")))
    handled = {int(code) for code in re.findall(r"^\s+(\d+): ", _object(script, "REASONS"), re.M)}
    contract = json.loads((ROOT / "api" / "openapi.json").read_text())
    assert set(reads) == set(scopes) == set(BOT_ROUTES)
    for name, target in reads.items():
        path, _, query = target.partition("?")
        operation = contract["paths"][path]["get"]
        assert operation["operationId"] == BOT_ROUTES[name]
        assert operation["security"] == [{"mainframe": [scopes[name]]}]
        for pair in filter(None, query.split("&")):
            key, _, value = pair.partition("=")
            query_params = {p["name"]: p for p in operation["parameters"] if p["in"] == "query"}
            assert value in query_params[key]["schema"]["enum"]
        codes = {int(code) for code in operation["responses"]} - {200, 409}
        assert codes <= handled, codes - handled
    assert "audit.status === 409" in script


def test_szejod_leaves_bot_routes_to_the_router(client: Client) -> None:
    person = mf.mint(mf.person_claims(scopes=["bot:approval", "bot:finding", "build:read"]))
    for target in ("/v1/bot/approvals?status=pending", "/v1/bot/findings", "/v1/bot/audit/verify"):
        status, _, body = client.get(target, token=person)
        assert status == 404
        assert json.loads(body)["error"]["code"] == "not_found"


CONSOLE_ORIGIN = "https://console.example.com"


@pytest.fixture
def cross(paths: SzejoPaths) -> Iterator[Client]:
    settings = server.Settings(port=0, console_origin=CONSOLE_ORIGIN)
    service = server.Service(paths, mf.verifier(), settings)
    service.probe = lambda url, host: 0
    httpd = server.make_server(service, "127.0.0.1", 0, allow_non_loopback=False)
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05})
    thread.start()
    try:
        yield Client(f"http://127.0.0.1:{httpd.server_address[1]}", audit.resolve_path(paths.root))
    finally:
        httpd.shutdown()
        thread.join()
        httpd.server_close()


def _call(
    client: Client, path: str, method: str, headers: dict[str, str]
) -> tuple[int, dict[str, str]]:
    request = urllib.request.Request(client.base + path, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, dict(response.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers)


def test_the_console_origin_may_read_get_routes_from_a_browser(cross: Client) -> None:
    ask = {
        "Origin": CONSOLE_ORIGIN,
        "Access-Control-Request-Method": "GET",
        "Access-Control-Request-Headers": "authorization",
        "Access-Control-Request-Private-Network": "true",
    }
    status, head = _call(cross, "/v1/build/apps", "OPTIONS", ask)
    assert status == 204
    assert head["Access-Control-Allow-Origin"] == CONSOLE_ORIGIN
    assert head["Access-Control-Allow-Methods"] == "GET"
    assert head["Access-Control-Allow-Headers"] == "Authorization"
    assert head["Access-Control-Allow-Private-Network"] == "true"
    assert cross.events() == []
    status, head = _call(
        cross,
        "/v1/build/apps",
        "GET",
        {"Origin": CONSOLE_ORIGIN, "Authorization": f"Bearer {token('build:read')}"},
    )
    assert status == 200
    assert head["Access-Control-Allow-Origin"] == CONSOLE_ORIGIN
    assert head["Vary"] == "Origin"


def test_other_origins_and_writes_get_no_browser_access(cross: Client) -> None:
    for origin, method in (("https://evil.example.com", "GET"), (CONSOLE_ORIGIN, "POST")):
        ask = {"Origin": origin, "Access-Control-Request-Method": method}
        status, head = _call(cross, "/v1/build/apps", "OPTIONS", ask)
        assert status == 405
        assert "Access-Control-Allow-Origin" not in head
    status, head = _call(cross, "/v1/build/apps", "GET", {"Origin": "https://evil.example.com"})
    assert status == 401
    assert "Access-Control-Allow-Origin" not in head


def test_szejod_answers_no_browser_from_elsewhere_without_a_console_origin(client: Client) -> None:
    ask = {"Origin": CONSOLE_ORIGIN, "Access-Control-Request-Method": "GET"}
    status, head = _call(client, "/v1/build/apps", "OPTIONS", ask)
    assert status == 405
    assert "Access-Control-Allow-Origin" not in head


def test_the_worker_serves_the_same_files_as_szejod() -> None:
    worker = (ROOT / "console" / "worker.js").read_text(encoding="utf-8")
    found = re.search(r"export const SUFFIXES = \[([^\]]*)\];", worker)
    assert found is not None
    assert re.findall(r"'([^']+)'", found.group(1)) == list(server.CONSOLE_TYPES)
    assert "connect-src" in worker and "frame-ancestors 'none'" in worker
    config = (ROOT / "console" / "wrangler.jsonc").read_text(encoding="utf-8")
    body = json.loads("\n".join(line for line in config.splitlines() if not line.startswith("//")))
    assert body["assets"]["directory"] == "../ui"
    assert body["assets"]["run_worker_first"] is True
    assert (body["workers_dev"], body["preview_urls"]) == (False, False)
    assert '<meta name="szejo-api" content="">' in (UI / "index.html").read_text(encoding="utf-8")
