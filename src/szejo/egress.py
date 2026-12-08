from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from szejo import audit

PROXY_LISTEN_PORT = 15001
ENVOY_IMAGE = "envoyproxy/envoy:v1.31.5"
DOMAIN_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)
METHOD_PATTERN = re.compile(r"^[A-Z][A-Z0-9-]{0,31}$")
PATH_PATTERN = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$")


class EgressError(Exception):
    pass


@dataclass(frozen=True)
class EgressRule:
    domain: str
    methods: tuple[str, ...]
    paths: tuple[str, ...]
    https_connect: bool

    @property
    def rule_id(self) -> str:
        kind = "suffix" if self.domain.startswith("*.") else "exact"
        host = self.domain[2:] if kind == "suffix" else self.domain
        return f"{kind}:{host}"


def _validate_domain(domain: str) -> str:
    value = domain.strip().lower()
    if not value or value == "*" or (value.startswith("*") and not value.startswith("*.")):
        raise EgressError(
            "egress rule domain must be an exact hostname or '*.' suffix; bare '*' is refused"
        )
    if value.startswith("*."):
        rest = value[2:]
        if not rest or "*" in rest or rest.startswith(".") or rest.endswith("."):
            raise EgressError(f"invalid egress rule domain: {domain!r}")
        labels = rest.split(".")
        if len(labels) < 2 or any(DOMAIN_LABEL.fullmatch(part) is None for part in labels):
            raise EgressError(f"invalid egress rule domain: {domain!r}")
        return value
    if "*" in value or value.startswith(".") or value.endswith("."):
        raise EgressError(f"invalid egress rule domain: {domain!r}")
    labels = value.split(".")
    if len(labels) < 2 or any(DOMAIN_LABEL.fullmatch(part) is None for part in labels):
        raise EgressError(f"invalid egress rule domain: {domain!r}")
    return value


def _validate_methods(raw: Any) -> tuple[str, ...]:
    if not isinstance(raw, list) or not raw:
        raise EgressError("egress rule methods must be a non-empty list of strings")
    methods: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise EgressError("egress rule methods must be a non-empty list of strings")
        method = item.strip().upper()
        if not METHOD_PATTERN.fullmatch(method):
            raise EgressError(f"invalid egress rule method: {item!r}")
        if method == "CONNECT":
            raise EgressError(
                "egress rule methods cannot include CONNECT; set https_connect=true for host:443"
            )
        methods.append(method)
    return tuple(sorted(set(methods)))


def _validate_paths(raw: Any) -> tuple[str, ...]:
    if not isinstance(raw, list) or not raw:
        raise EgressError("egress rule paths must be a non-empty list of path prefixes")
    paths: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise EgressError("egress rule paths must be a non-empty list of path prefixes")
        path = item.strip()
        if ".." in path or not PATH_PATTERN.fullmatch(path):
            raise EgressError(f"invalid egress rule path: {item!r}")
        paths.append(path)
    return tuple(sorted(set(paths)))


def parse_egress_rule(raw: Any, path: str) -> EgressRule:
    if isinstance(raw, str):
        raise EgressError(
            f"{path} must be a list of rule objects "
            "(domain, methods, paths, https_connect); string entries are no longer accepted"
        )
    if not isinstance(raw, dict):
        raise EgressError(f"{path} must be a rule object")
    domain = _validate_domain(raw.get("domain", "") if isinstance(raw.get("domain"), str) else "")
    methods = _validate_methods(raw.get("methods"))
    paths = _validate_paths(raw.get("paths"))
    https_connect = raw.get("https_connect", False)
    if not isinstance(https_connect, bool):
        raise EgressError(f"{path}.https_connect must be a boolean")
    return EgressRule(
        domain=domain,
        methods=methods,
        paths=paths,
        https_connect=https_connect,
    )


def parse_egress_allowlist(raw: Any) -> tuple[EgressRule, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise EgressError("sandbox spec egress_allowlist must be a list of rule objects")
    rules = [parse_egress_rule(item, f"egress_allowlist[{idx}]") for idx, item in enumerate(raw)]
    rules.sort(key=lambda rule: (rule.domain, rule.methods, rule.paths, rule.https_connect))
    return tuple(rules)


def domain_matches(rule_domain: str, host: str) -> bool:
    host = host.lower().split(":", 1)[0]
    if rule_domain.startswith("*."):
        suffix = rule_domain[2:]
        return host == suffix or host.endswith("." + suffix)
    return host == rule_domain


def _path_matches(path: str, prefix: str) -> bool:
    if prefix == "/":
        return path.startswith("/")
    if path == prefix:
        return True
    if prefix.endswith("/"):
        return path.startswith(prefix)
    return path.startswith(prefix + "/")


def match_rule(
    rules: tuple[EgressRule, ...],
    *,
    host: str,
    method: str,
    path: str | None,
) -> EgressRule | None:
    method_u = method.upper()
    authority = host.lower()
    for rule in rules:
        if not domain_matches(rule.domain, authority):
            continue
        if method_u == "CONNECT":
            if not rule.https_connect:
                continue
            if ":" not in authority:
                continue
            if authority.rsplit(":", 1)[1] != "443":
                continue
            return rule
        if method_u not in rule.methods:
            continue
        if path is None:
            continue
        if any(_path_matches(path, prefix) for prefix in rule.paths):
            return rule
    return None


def _authority_match(domain: str) -> dict[str, Any]:
    if domain.startswith("*."):
        suffix = domain[2:]
        return {
            "name": ":authority",
            "string_match": {
                "safe_regex": {
                    "regex": rf"^(.+\.)?{re.escape(suffix)}(:[0-9]+)?$",
                }
            },
        }
    return {
        "name": ":authority",
        "string_match": {
            "safe_regex": {
                "regex": rf"^{re.escape(domain)}(:[0-9]+)?$",
            }
        },
    }


def _connect_authority_match(domain: str) -> dict[str, Any]:
    if domain.startswith("*."):
        suffix = domain[2:]
        return {
            "name": ":authority",
            "string_match": {
                "safe_regex": {
                    "regex": rf"^(.+\.)?{re.escape(suffix)}:443$",
                }
            },
        }
    return {
        "name": ":authority",
        "string_match": {
            "safe_regex": {
                "regex": rf"^{re.escape(domain)}:443$",
            }
        },
    }


def _http_policies(rules: tuple[EgressRule, ...]) -> dict[str, Any]:
    policies: dict[str, Any] = {}
    for idx, rule in enumerate(rules):
        for method in rule.methods:
            for path in rule.paths:
                name = f"http_{idx}_{method}_{path}".replace("/", "_").replace(".", "_")
                policies[name] = {
                    "permissions": [
                        {
                            "and_rules": {
                                "rules": [
                                    {"header": _authority_match(rule.domain)},
                                    {
                                        "header": {
                                            "name": ":method",
                                            "string_match": {"exact": method},
                                        }
                                    },
                                    {
                                        "url_path": {
                                            "path": (
                                                {"prefix": "/"}
                                                if path == "/"
                                                else {
                                                    "safe_regex": {
                                                        "regex": (
                                                            rf"^{re.escape(path.rstrip('/'))}"
                                                            r"(/.*)?$"
                                                        )
                                                    }
                                                }
                                            )
                                        }
                                    },
                                ]
                            }
                        }
                    ],
                    "principals": [{"any": True}],
                }
        if rule.https_connect:
            name = f"connect_{idx}".replace(".", "_")
            policies[name] = {
                "permissions": [
                    {
                        "and_rules": {
                            "rules": [
                                {"header": _connect_authority_match(rule.domain)},
                                {
                                    "header": {
                                        "name": ":method",
                                        "string_match": {"exact": "CONNECT"},
                                    }
                                },
                            ]
                        }
                    }
                ],
                "principals": [{"any": True}],
            }
    if not policies:
        policies["deny_all_placeholder"] = {
            "permissions": [{"header": {"name": ":method", "string_match": {"exact": "__NONE__"}}}],
            "principals": [{"any": True}],
        }
    return dict(sorted(policies.items()))


def render_envoy_config(
    rules: tuple[EgressRule, ...],
    *,
    listen_port: int = PROXY_LISTEN_PORT,
) -> str:
    dns_cache = {
        "name": "szejo_dynamic_forward_proxy_cache",
        "dns_lookup_family": "V4_ONLY",
    }
    config: dict[str, Any] = {
        "admin": {
            "address": {
                "socket_address": {
                    "address": "127.0.0.1",
                    "port_value": 9901,
                }
            }
        },
        "static_resources": {
            "clusters": [
                {
                    "name": "dynamic_forward_proxy_cluster",
                    "lb_policy": "CLUSTER_PROVIDED",
                    "cluster_type": {
                        "name": "envoy.clusters.dynamic_forward_proxy",
                        "typed_config": {
                            "@type": (
                                "type.googleapis.com/envoy.extensions.clusters"
                                ".dynamic_forward_proxy.v3.ClusterConfig"
                            ),
                            "dns_cache_config": dns_cache,
                        },
                    },
                }
            ],
            "listeners": [
                {
                    "name": "szejo_egress_proxy",
                    "address": {
                        "socket_address": {
                            "address": "0.0.0.0",
                            "port_value": listen_port,
                        }
                    },
                    "filter_chains": [
                        {
                            "filters": [
                                {
                                    "name": "envoy.filters.network.http_connection_manager",
                                    "typed_config": {
                                        "@type": (
                                            "type.googleapis.com/envoy.extensions.filters.network"
                                            ".http_connection_manager.v3.HttpConnectionManager"
                                        ),
                                        "stat_prefix": "szejo_egress",
                                        "codec_type": "AUTO",
                                        "http2_protocol_options": {"allow_connect": True},
                                        "http_filters": [
                                            {
                                                "name": "envoy.filters.http.rbac",
                                                "typed_config": {
                                                    "@type": (
                                                        "type.googleapis.com/envoy.extensions"
                                                        ".filters.http.rbac.v3.RBAC"
                                                    ),
                                                    "rules": {
                                                        "action": "ALLOW",
                                                        "policies": _http_policies(rules),
                                                    },
                                                },
                                            },
                                            {
                                                "name": "envoy.filters.http.dynamic_forward_proxy",
                                                "typed_config": {
                                                    "@type": (
                                                        "type.googleapis.com/envoy.extensions"
                                                        ".filters.http.dynamic_forward_proxy.v3"
                                                        ".FilterConfig"
                                                    ),
                                                    "dns_cache_config": dns_cache,
                                                },
                                            },
                                            {
                                                "name": "envoy.filters.http.router",
                                                "typed_config": {
                                                    "@type": (
                                                        "type.googleapis.com/envoy.extensions"
                                                        ".filters.http.router.v3.Router"
                                                    )
                                                },
                                            },
                                        ],
                                        "route_config": {
                                            "name": "local_route",
                                            "virtual_hosts": [
                                                {
                                                    "name": "szejo_forward",
                                                    "domains": ["*"],
                                                    "routes": [
                                                        {
                                                            "match": {"connect_matcher": {}},
                                                            "route": {
                                                                "cluster": (
                                                                    "dynamic_forward_proxy_cluster"
                                                                ),
                                                                "upgrade_configs": [
                                                                    {
                                                                        "upgrade_type": "CONNECT",
                                                                        "connect_config": {},
                                                                    }
                                                                ],
                                                            },
                                                        },
                                                        {
                                                            "match": {"prefix": "/"},
                                                            "route": {
                                                                "cluster": (
                                                                    "dynamic_forward_proxy_cluster"
                                                                )
                                                            },
                                                        },
                                                    ],
                                                }
                                            ],
                                        },
                                        "access_log": [
                                            {
                                                "name": "envoy.access_loggers.file",
                                                "typed_config": {
                                                    "@type": (
                                                        "type.googleapis.com/envoy.extensions"
                                                        ".access_loggers.file.v3.FileAccessLog"
                                                    ),
                                                    "path": "/var/log/envoy/access.json",
                                                    "json_format": {
                                                        "authority": "%REQ(:AUTHORITY)%",
                                                        "method": "%REQ(:METHOD)%",
                                                        "path": (
                                                            "%REQ(X-ENVOY-ORIGINAL-PATH?:PATH)%"
                                                        ),
                                                        "response_code": "%RESPONSE_CODE%",
                                                        "response_code_details": (
                                                            "%RESPONSE_CODE_DETAILS%"
                                                        ),
                                                        "response_flags": "%RESPONSE_FLAGS%",
                                                    },
                                                },
                                            }
                                        ],
                                    },
                                }
                            ]
                        }
                    ],
                }
            ],
        },
    }
    return json.dumps(config, sort_keys=True, indent=2) + "\n"


def _envoy_denied(entry: dict[str, Any], response_code: int) -> bool:
    details = str(entry.get("response_code_details") or "")
    flags = str(entry.get("response_flags") or "")
    if details.startswith("rbac_access_denied"):
        return True
    if "RBAC" in flags.upper():
        return True
    return response_code == 0


def access_log_to_audit_data(
    rules: tuple[EgressRule, ...],
    entry: dict[str, Any],
) -> tuple[str, dict[str, Any]]:
    method = str(entry.get("method") or "")
    authority = str(entry.get("authority") or "")
    path = entry.get("path")
    path_value = None if path in (None, "", "-") or method.upper() == "CONNECT" else str(path)
    try:
        code = int(entry.get("response_code") or 0)
    except (TypeError, ValueError):
        code = 0
    matched = match_rule(rules, host=authority, method=method, path=path_value)
    decision = "deny" if _envoy_denied(entry, code) else "allow"
    event_type = audit.EGRESS_ALLOWED if decision == "allow" else audit.EGRESS_DENIED
    data = {
        "decision": decision,
        "host": authority,
        "method": method,
        "path": path_value,
        "response_code": code,
        "rule": None if matched is None else matched.rule_id,
    }
    return event_type, data
