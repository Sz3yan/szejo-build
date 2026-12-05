from __future__ import annotations

import sys
from typing import Any

from szejo.clients import (
    ClientsError,
    NetworkClient,
    clients_dir,
    list_client_files,
    load_network_client,
)
from szejo.discovery import SzejoPaths, find_szejo_paths
from szejo.egress import EgressRule, render_envoy_config
from szejo.schemautil import ContractError, atomic_write_text, dumps_json

RENDER_DIR = ("network", "render")
INGRESS_NAME = "ingress-envoy.json"
EGRESS_NAME = "egress-envoy.json"
INGRESS_LISTEN_PORT = 8080


class NetworkError(Exception):
    pass


def render_dir(paths: SzejoPaths):
    return paths.root.joinpath(*RENDER_DIR)


def _cluster_name(client_id: str) -> str:
    return f"szejo_client_{client_id.replace('-', '_')}"


def select_ingress_clients(
    clients: list[NetworkClient],
) -> tuple[list[NetworkClient], list[tuple[str, str]]]:
    selected: list[NetworkClient] = []
    skipped: list[tuple[str, str]] = []
    for client in sorted(clients, key=lambda item: item.id):
        if client.status != "present":
            continue
        if client.exposure == "public" and client.public_approval != "approved":
            skipped.append(
                (
                    client.id,
                    f"public exposure requires approved (got {client.public_approval!r})",
                )
            )
            continue
        selected.append(client)
    return selected, skipped


def render_ingress_config(clients: list[NetworkClient]) -> str:
    selected, _skipped = select_ingress_clients(clients)
    clusters: list[dict[str, Any]] = []
    virtual_hosts: list[dict[str, Any]] = []
    for client in selected:
        cluster = _cluster_name(client.id)
        clusters.append(
            {
                "connect_timeout": "1s",
                "load_assignment": {
                    "cluster_name": cluster,
                    "endpoints": [
                        {
                            "lb_endpoints": [
                                {
                                    "endpoint": {
                                        "address": {
                                            "socket_address": {
                                                "address": client.address,
                                                "port_value": client.port,
                                            }
                                        }
                                    }
                                }
                            ]
                        }
                    ],
                },
                "name": cluster,
                "type": "STRICT_DNS",
            }
        )
        routes = []
        for route in sorted(client.routes, key=lambda item: item.prefix):
            routes.append(
                {
                    "match": {"prefix": route.prefix},
                    "route": {"cluster": cluster},
                }
            )
        virtual_hosts.append(
            {
                "domains": [client.address, f"{client.address}:{client.port}"],
                "name": client.id,
                "routes": routes,
            }
        )
    config: dict[str, Any] = {
        "static_resources": {
            "clusters": clusters,
            "listeners": [
                {
                    "address": {
                        "socket_address": {
                            "address": "127.0.0.1",
                            "port_value": INGRESS_LISTEN_PORT,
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
                                        "http_filters": [
                                            {
                                                "name": "envoy.filters.http.router",
                                                "typed_config": {
                                                    "@type": (
                                                        "type.googleapis.com/envoy.extensions"
                                                        ".filters.http.router.v3.Router"
                                                    )
                                                },
                                            }
                                        ],
                                        "route_config": {
                                            "name": "szejo_ingress",
                                            "virtual_hosts": virtual_hosts,
                                        },
                                        "stat_prefix": "szejo_ingress",
                                    },
                                }
                            ]
                        }
                    ],
                    "name": "szejo_ingress",
                }
            ],
        }
    }
    return dumps_json(config)


def _merge_egress_rules(clients: list[NetworkClient]) -> tuple[EgressRule, ...]:
    rules: list[EgressRule] = []
    for client in clients:
        if client.status != "present":
            continue
        rules.extend(client.egress_allowlist)
    rules.sort(key=lambda rule: (rule.domain, rule.methods, rule.paths, rule.https_connect))
    unique: list[EgressRule] = []
    seen: set[tuple[Any, ...]] = set()
    for rule in rules:
        key = (rule.domain, rule.methods, rule.paths, rule.https_connect)
        if key in seen:
            continue
        seen.add(key)
        unique.append(rule)
    return tuple(unique)


def load_clients_for_render(paths: SzejoPaths) -> list[NetworkClient]:
    directory = clients_dir(paths)
    if not directory.is_dir():
        raise NetworkError(f"missing clients directory: {directory}")
    files = list_client_files(paths)
    if not files:
        raise NetworkError(f"no client files found under {directory}")
    clients = [load_network_client(path, paths) for path in files]
    clients.sort(key=lambda client: client.id)
    return clients


def render_network(paths: SzejoPaths | None = None) -> int:
    szejo = paths or find_szejo_paths()
    clients = load_clients_for_render(szejo)
    _selected, skipped = select_ingress_clients(clients)
    for client_id, reason in skipped:
        print(f"skipped {client_id}: {reason}")
    ingress = render_ingress_config(clients)
    egress = render_envoy_config(_merge_egress_rules(clients))
    out = render_dir(szejo)
    ingress_path = out / INGRESS_NAME
    egress_path = out / EGRESS_NAME
    wrote_ingress = atomic_write_text(ingress_path, ingress)
    wrote_egress = atomic_write_text(egress_path, egress)
    print(f"{'wrote' if wrote_ingress else 'unchanged'} {ingress_path}")
    print(f"{'wrote' if wrote_egress else 'unchanged'} {egress_path}")
    return 0


def cmd_network_render() -> int:
    try:
        return render_network()
    except (NetworkError, ClientsError, ContractError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
