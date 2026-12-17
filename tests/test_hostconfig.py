from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from szejo import hostconfig
from szejo.discovery import SzejoPaths, find_szejo_paths
from szejo.hostconfig import HostConfig, HostConfigError
from szejo.schemautil import validate_instance

REPO_ROOT = Path(__file__).resolve().parents[1]
LAN = "10" + ".1.2.3"
TAILNET = "100" + ".64.0.5"
SUFFIX = "build.example.internal"


def _paths(tmp_path: Path) -> SzejoPaths:
    root = tmp_path / "repo"
    root.mkdir()
    shutil.copytree(REPO_ROOT / ".szejo" / "schemas", root / ".szejo" / "schemas")
    return find_szejo_paths(root)


def _resolves_to(address: str) -> hostconfig.Resolver:
    return lambda name: [address] if name.endswith("." + SUFFIX) else []


def _binds(_: str) -> str | None:
    return None


def test_example_matches_schema() -> None:
    paths = find_szejo_paths(REPO_ROOT)
    raw = json.loads((REPO_ROOT / ".szejo" / "build.example.json").read_text(encoding="utf-8"))
    assert validate_instance(raw, "build.schema.json", paths=paths) == []


@pytest.mark.parametrize("raw", ["build.example.internal", "Build.Example.Internal.", "a.b"])
def test_suffix_accepts_dns_names(raw: str) -> None:
    assert hostconfig.normalize_suffix(raw) == raw.lower().rstrip(".")


@pytest.mark.parametrize("raw", ["internal", "*.build.example.internal", "a..b", "-a.b", "a_b.c"])
def test_suffix_rejects_non_names(raw: str) -> None:
    with pytest.raises(HostConfigError):
        hostconfig.normalize_suffix(raw)


@pytest.mark.parametrize("raw", [LAN, TAILNET, "127.0.0.1", "192.0.2.10", "::1"])
def test_listen_accepts_private_addresses(raw: str) -> None:
    assert hostconfig.address_problem(raw) is None


@pytest.mark.parametrize(
    ("raw", "words"),
    [
        ("0.0.0.0", "every interface"),
        ("::", "every interface"),
        ("8.8.8.8", "public"),
        ("169" + ".254.1.1", "not an address"),
        ("not-an-ip", "not an IP"),
    ],
)
def test_listen_rejects_exposing_addresses(raw: str, words: str) -> None:
    problem = hostconfig.address_problem(raw)
    assert problem is not None
    assert words in problem


def test_init_writes_config_and_passes_checks(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    paths = _paths(tmp_path)
    rc = hostconfig.cmd_init(
        SUFFIX,
        LAN,
        None,
        paths=paths,
        interactive=False,
        resolver=_resolves_to(LAN),
        binder=_binds,
    )
    out = capsys.readouterr().out
    assert rc == 0
    saved = json.loads(paths.config_path("build").read_text(encoding="utf-8"))
    assert saved == {"version": 1, "suffix": SUFFIX, "listen": LAN, "port": 80}
    assert f"*.{SUFFIX}  A  {LAN}" in out
    assert "✗" not in out
    assert f"http://<branch>.<app>.{SUFFIX}" in out
    assert "port forwards" in out


def test_init_fails_until_dns_points_at_the_host(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    paths = _paths(tmp_path)
    rc = hostconfig.cmd_init(
        SUFFIX, LAN, None, paths=paths, interactive=False, resolver=lambda _: [], binder=_binds
    )
    assert rc == 1
    assert "add the record above" in capsys.readouterr().out
    rc = hostconfig.cmd_init(
        None,
        None,
        None,
        paths=paths,
        interactive=False,
        resolver=_resolves_to(TAILNET),
        binder=_binds,
    )
    out = capsys.readouterr().out
    assert rc == 1
    assert f"points at {TAILNET}, not {LAN}" in out
    assert "wrote" not in out


def test_init_reports_an_address_not_on_this_host(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    paths = _paths(tmp_path)
    rc = hostconfig.cmd_init(
        SUFFIX,
        LAN,
        None,
        paths=paths,
        interactive=False,
        resolver=_resolves_to(LAN),
        binder=lambda _: "Cannot assign requested address",
    )
    assert rc == 1
    assert "Cannot assign requested address" in capsys.readouterr().out


def test_loopback_is_flagged_as_this_host_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    paths = _paths(tmp_path)
    rc = hostconfig.cmd_init(
        SUFFIX,
        "127.0.0.1",
        8080,
        paths=paths,
        interactive=False,
        resolver=_resolves_to("127.0.0.1"),
        binder=_binds,
    )
    out = capsys.readouterr().out
    assert rc == 1
    assert "loopback works on this host only" in out
    assert f"http://<app>.{SUFFIX}:8080" in out


def test_init_refuses_public_address_and_writes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    paths = _paths(tmp_path)
    rc = hostconfig.cmd_init(SUFFIX, "8.8.8.8", None, paths=paths, interactive=False)
    assert rc == 1
    assert "public internet address" in capsys.readouterr().err
    assert not paths.config_path("build").exists()


def test_init_needs_listen_when_not_interactive(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    paths = _paths(tmp_path)
    rc = hostconfig.cmd_init(None, None, None, paths=paths, interactive=False)
    assert rc == 1
    assert "--listen" in capsys.readouterr().err


def test_interactive_offers_detected_addresses(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    answers = iter(["", ""])
    config = hostconfig.resolve_config(
        paths,
        None,
        None,
        None,
        interactive=True,
        ask=lambda _: next(answers),
        candidates=lambda: [TAILNET, LAN],
    )
    assert config == HostConfig(suffix=SUFFIX, listen=TAILNET, port=80)


def test_load_rejects_edited_public_address(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    document = {"version": 1, "suffix": SUFFIX, "listen": "8.8.8.8", "port": 80}
    paths.config_path("build").write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(HostConfigError, match="public"):
        hostconfig.load(paths)


def test_ipv6_listen_gets_an_aaaa_record() -> None:
    config = HostConfig(suffix=SUFFIX, listen="::1")
    assert config.record() == f"*.{SUFFIX}  AAAA  ::1"
    assert config.url(config.app_host("demo", "new-login")) == f"http://new-login.demo.{SUFFIX}"
