from __future__ import annotations

import pytest

from szejo.egress import access_log_to_audit_data, parse_egress_allowlist, render_envoy_config
from szejo.sandbox import SandboxError, parse_sandbox_spec


def _rule(
    domain: str = "example.com",
    methods: list[str] | None = None,
    paths: list[str] | None = None,
    https_connect: bool = False,
) -> dict[str, object]:
    return {
        "domain": domain,
        "methods": methods or ["GET", "HEAD"],
        "paths": paths or ["/"],
        "https_connect": https_connect,
    }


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
        "egress_allowlist": [_rule()],
    }
    data.update(overrides)
    return data


def test_parse_accepts_example_shape() -> None:
    spec = parse_sandbox_spec(_base())
    assert spec.image == "busybox:1.37.0"
    assert spec.network == "none"
    assert len(spec.egress_allowlist) == 1
    assert spec.egress_allowlist[0].domain == "example.com"
    assert spec.pool.size == 0
    assert spec.resources.pids == 64


def test_parse_accepts_egress_proxy() -> None:
    spec = parse_sandbox_spec(
        _base(
            network="egress-proxy",
            egress_allowlist=[_rule(https_connect=True)],
        )
    )
    assert spec.network == "egress-proxy"
    assert spec.egress_allowlist[0].https_connect is True


def test_parse_rejects_old_string_allowlist() -> None:
    with pytest.raises(SandboxError, match="rule objects"):
        parse_sandbox_spec(_base(egress_allowlist=["example.com"]))


def test_parse_rejects_star_domain() -> None:
    with pytest.raises(SandboxError, match=r"\*|refused"):
        parse_sandbox_spec(_base(egress_allowlist=[_rule(domain="*")]))


def test_envoy_render_is_byte_identical() -> None:
    spec = parse_sandbox_spec(
        _base(
            network="egress-proxy",
            egress_allowlist=[
                _rule(domain="upstream.example.com", methods=["GET"], paths=["/get"]),
                _rule(domain="*.example.com", methods=["HEAD"], paths=["/"], https_connect=True),
            ],
        )
    )
    first = render_envoy_config(spec.egress_allowlist)
    second = render_envoy_config(spec.egress_allowlist)
    assert first == second
    assert first.endswith("\n")
    assert '"action": "ALLOW"' in first
    assert "%RESPONSE_CODE_DETAILS%" in first


def test_audit_decision_follows_rbac_not_upstream_status() -> None:
    rules = parse_egress_allowlist([_rule(paths=["/gone", "/get"])])
    allow_404_type, allow_404 = access_log_to_audit_data(
        rules,
        {
            "authority": "example.com",
            "method": "GET",
            "path": "/gone",
            "response_code": "404",
            "response_code_details": "via_upstream",
            "response_flags": "-",
        },
    )
    assert allow_404_type == "build.sandbox.egress.allowed"
    assert allow_404["decision"] == "allow"
    assert allow_404["response_code"] == 404
    deny_type, deny = access_log_to_audit_data(
        rules,
        {
            "authority": "example.com",
            "method": "POST",
            "path": "/get",
            "response_code": "403",
            "response_code_details": "rbac_access_denied_matched_policy[none]",
            "response_flags": "-",
        },
    )
    assert deny_type == "build.sandbox.egress.denied"
    assert deny["decision"] == "deny"
    assert deny["response_code"] == 403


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
        {"egress_allowlist": [_rule(domain="*")]},
        {"egress_allowlist": [_rule(methods=["CONNECT"])]},
    ],
)
def test_parse_refuses_weaker_specs(overrides: dict[str, object]) -> None:
    with pytest.raises(SandboxError):
        parse_sandbox_spec(_base(**overrides))
