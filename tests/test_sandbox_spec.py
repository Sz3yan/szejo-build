from __future__ import annotations

import pytest

from szejo.sandbox import SandboxError, parse_sandbox_spec


def _base(**overrides: object) -> dict[str, object]:
    data: dict[str, object] = {
        "version": 1,
        "image": "busybox:1.37.0",
        "user": "65534:65534",
        "workdir": "/workspace",
        "idle_minutes": 30,
        "audit_log": ".szejo/audit.json",
        "resources": {"memory": "256m", "cpus": "0.5", "pids": 64},
        "pool": {"size": 0},
        "network": "none",
        "egress_allowlist": ["example.com"],
    }
    data.update(overrides)
    return data


def test_parse_accepts_example_shape() -> None:
    spec = parse_sandbox_spec(_base())
    assert spec.image == "busybox:1.37.0"
    assert spec.network == "none"
    assert spec.egress_allowlist == ("example.com",)
    assert spec.pool.size == 0
    assert spec.resources.pids == 64


@pytest.mark.parametrize(
    "overrides",
    [
        {"privileged": True},
        {"network": "host"},
        {"network": "bridge"},
        {"read_only": False},
        {"cap_add": ["NET_RAW"]},
        {"user": "0:0"},
        {"user": "0:65534"},
        {"user": "root"},
        {"user": "nobody"},
        {"user": "65534"},
        {"user": "65534:"},
        {"user": ":65534"},
        {"user": "65534:65534:1"},
        {"workdir": "workspace"},
        {"workdir": "/workspace/../etc"},
        {"workdir": "/work space"},
        {"workdir": "/workspace;id"},
        {"pid": "host"},
        {"mounts": ["/:/host"]},
        {"security_opt": ["seccomp=unconfined"]},
        {"docker_socket": True},
    ],
)
def test_parse_refuses_weaker_specs(overrides: dict[str, object]) -> None:
    with pytest.raises(SandboxError):
        parse_sandbox_spec(_base(**overrides))
