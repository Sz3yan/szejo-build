from __future__ import annotations

import json
from pathlib import Path

import pytest

from szejo import sandbox as sandbox_mod
from szejo.discovery import find_szejo_paths
from szejo.sandbox import SandboxError, parse_sandbox_spec

REPO_ROOT = Path(__file__).resolve().parents[1]
ID = "sb-policy01"


def spec_for(**extra: object):
    raw = json.loads((REPO_ROOT / ".szejo" / "sandbox.example.json").read_text())
    raw.update(extra)
    return parse_sandbox_spec(raw)


def argv(spec) -> list[str]:
    paths = find_szejo_paths(REPO_ROOT)
    return sandbox_mod._hardening_args(spec, ID, sandbox_mod.ROLE_ACTIVE, paths)


def mask(args: list[str]) -> list[str]:
    return [
        "szejo.repo=<token>" if item.startswith(f"{sandbox_mod.LABEL_REPO}=") else item
        for item in args
    ]


EXPECTED_NONE = [
    "--name",
    "szejo-sb-policy01",
    "--label",
    f"{sandbox_mod.LABEL_MANAGED}=1",
    "--label",
    f"{sandbox_mod.LABEL_ID}={ID}",
    "--label",
    f"{sandbox_mod.LABEL_ROLE}={sandbox_mod.ROLE_ACTIVE}",
    "--label",
    "szejo.repo=<token>",
    "--user",
    "65534:65534",
    "--read-only",
    "--tmpfs",
    "/tmp:rw,noexec,nosuid,nodev,size=64m",
    "--tmpfs",
    "/run:rw,noexec,nosuid,nodev,size=16m",
    "--mount",
    f"type=volume,src={sandbox_mod.volume_name(ID)},dst=/workspace",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges:true",
    "--pids-limit",
    "64",
    "--memory",
    "256m",
    "--cpus",
    "0.5",
    "--network",
    "none",
    "--restart",
    "no",
]


def test_network_none_argv_is_pinned() -> None:
    spec = spec_for(network="none", egress_allowlist=[], secrets={})
    assert mask(argv(spec)) == EXPECTED_NONE


def test_egress_proxy_argv_keeps_every_hardening_flag_and_routes_through_the_proxy() -> None:
    spec = spec_for(network="egress-proxy")
    args = argv(spec)
    for flag in ("--cap-drop", "--security-opt", "--read-only", "--restart", "--user"):
        assert flag in args
    assert args[args.index("--network") + 1] == sandbox_mod.network_name(ID)
    assert "NO_PROXY=" in args
    assert any(item.startswith("HTTPS_PROXY=") for item in args)


@pytest.mark.parametrize(
    "drop",
    [
        ("--cap-drop", "ALL"),
        ("--security-opt", "no-new-privileges:true"),
        ("--user", "65534:65534"),
        ("--pids-limit", "64"),
        ("--memory", "256m"),
        ("--cpus", "0.5"),
        ("--restart", "no"),
        ("--network", "none"),
    ],
)
def test_removing_a_hardening_flag_is_refused(drop: tuple[str, str]) -> None:
    spec = spec_for(network="none", egress_allowlist=[], secrets={})
    args = list(EXPECTED_NONE)
    i = args.index(drop[0])
    del args[i : i + 2]
    with pytest.raises(SandboxError):
        sandbox_mod.require_hardening(args, spec)


def test_removing_read_only_is_refused() -> None:
    spec = spec_for(network="none", egress_allowlist=[], secrets={})
    args = [item for item in EXPECTED_NONE if item != "--read-only"]
    with pytest.raises(SandboxError):
        sandbox_mod.require_hardening(args, spec)


@pytest.mark.parametrize(
    "extra",
    [
        ["--privileged"],
        ["--cap-add", "SYS_ADMIN"],
        ["--pid", "host"],
        ["--ipc", "host"],
        ["--volume", "/:/host"],
        ["-v", "/var/run/docker.sock:/var/run/docker.sock"],
        ["--mount", "type=bind,src=/,dst=/host"],
        ["--device", "/dev/kmsg"],
    ],
)
def test_adding_a_weakening_flag_is_refused(extra: list[str]) -> None:
    spec = spec_for(network="none", egress_allowlist=[], secrets={})
    with pytest.raises(SandboxError):
        sandbox_mod.require_hardening([*EXPECTED_NONE, *extra], spec)


@pytest.mark.parametrize("network", ["host", "bridge", "container:other"])
def test_a_weak_network_in_the_argv_is_refused(network: str) -> None:
    spec = spec_for(network="none", egress_allowlist=[], secrets={})
    args = list(EXPECTED_NONE)
    args[args.index("--network") + 1] = network
    with pytest.raises(SandboxError):
        sandbox_mod.require_hardening(args, spec)
