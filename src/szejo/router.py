from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from szejo.discovery import SzejoPaths
from szejo.egress import ENVOY_IMAGE
from szejo.hostconfig import HostConfig
from szejo.schemautil import dumps_json

CONTAINER = "szejo-router"
NETWORK = "szejo-apps"
MOUNT = "/etc/szejo"
INSIDE_PORT = 8080
ADMIN_PORT = 9901
CLUSTER_TYPE = "type.googleapis.com/envoy.config.cluster.v3.Cluster"
ROUTES_TYPE = "type.googleapis.com/envoy.config.route.v3.RouteConfiguration"
HCM_TYPE = (
    "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3"
    ".HttpConnectionManager"
)
ROUTER_TYPE = "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router"


class RouterError(Exception):
    pass


@dataclass(frozen=True)
class Route:
    host: str
    cluster: str
    target: str
    port: int


def router_dir(paths: SzejoPaths) -> Path:
    return paths.szejo_dir / "state" / "router"


def _file_source(name: str) -> dict[str, Any]:
    return {
        "path_config_source": {
            "path": f"{MOUNT}/{name}",
            "watched_directory": {"path": MOUNT},
        },
        "resource_api_version": "V3",
    }


def bootstrap() -> dict[str, Any]:
    return {
        "node": {"id": CONTAINER, "cluster": "szejo"},
        "admin": {"address": {"socket_address": {"address": "0.0.0.0", "port_value": ADMIN_PORT}}},
        "dynamic_resources": {"cds_config": _file_source("clusters.json")},
        "static_resources": {
            "listeners": [
                {
                    "name": "szejo_apps",
                    "address": {
                        "socket_address": {"address": "0.0.0.0", "port_value": INSIDE_PORT}
                    },
                    "filter_chains": [
                        {
                            "filters": [
                                {
                                    "name": "envoy.filters.network.http_connection_manager",
                                    "typed_config": {
                                        "@type": HCM_TYPE,
                                        "stat_prefix": "szejo_apps",
                                        "rds": {
                                            "route_config_name": "szejo_apps",
                                            "config_source": _file_source("routes.json"),
                                        },
                                        "http_filters": [
                                            {
                                                "name": "envoy.filters.http.router",
                                                "typed_config": {"@type": ROUTER_TYPE},
                                            }
                                        ],
                                    },
                                }
                            ]
                        }
                    ],
                }
            ]
        },
    }


def clusters(routes: list[Route]) -> dict[str, Any]:
    resources = [
        {
            "@type": CLUSTER_TYPE,
            "name": route.cluster,
            "type": "STRICT_DNS",
            "connect_timeout": "2s",
            "load_assignment": {
                "cluster_name": route.cluster,
                "endpoints": [
                    {
                        "lb_endpoints": [
                            {
                                "endpoint": {
                                    "address": {
                                        "socket_address": {
                                            "address": route.target,
                                            "port_value": route.port,
                                        }
                                    }
                                }
                            }
                        ]
                    }
                ],
            },
        }
        for route in sorted(routes, key=lambda r: r.cluster)
    ]
    return {"version_info": _version(resources), "resources": resources}


def route_table(routes: list[Route], config: HostConfig) -> dict[str, Any]:
    hosts = [
        {
            "name": route.cluster,
            "domains": sorted({route.host, f"{route.host}:{config.port}"}),
            "routes": [{"match": {"prefix": "/"}, "route": {"cluster": route.cluster}}],
        }
        for route in sorted(routes, key=lambda r: r.host)
    ]
    hosts.append(
        {
            "name": "unknown",
            "domains": ["*"],
            "routes": [
                {
                    "match": {"prefix": "/"},
                    "direct_response": {
                        "status": 404,
                        "body": {"inline_string": "no app at this address: run szejo status\n"},
                    },
                }
            ],
        }
    )
    resource = {"@type": ROUTES_TYPE, "name": "szejo_apps", "virtual_hosts": hosts}
    return {"version_info": _version([resource]), "resources": [resource]}


def _version(resources: list[dict[str, Any]]) -> str:
    return hashlib.sha256(json.dumps(resources, sort_keys=True).encode()).hexdigest()[:16]


def _publish(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file() and path.read_text(encoding="utf-8") == text:
        return
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def write(paths: SzejoPaths, config: HostConfig, routes: list[Route]) -> None:
    directory = router_dir(paths)
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o755)
    _publish(directory / "envoy.json", dumps_json(bootstrap()))
    _publish(directory / "clusters.json", dumps_json(clusters(routes)))
    _publish(directory / "routes.json", dumps_json(route_table(routes, config)))


def _docker(*args: str) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            ["docker", *args], capture_output=True, text=True, timeout=120, check=False
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RouterError(f"docker could not run: {exc}") from exc


def _publish_spec(config: HostConfig) -> str:
    listen = f"[{config.listen}]" if ":" in config.listen else config.listen
    return f"{listen}:{config.port}:{INSIDE_PORT}"


def ensure_network() -> None:
    if _docker("network", "inspect", NETWORK).returncode != 0:
        made = _docker("network", "create", "--label", "szejo.router=1", NETWORK)
        if made.returncode != 0:
            raise RouterError(f"could not create the {NETWORK} network: {made.stderr.strip()}")


def ensure_running(paths: SzejoPaths, config: HostConfig) -> None:
    ensure_network()
    publish = _publish_spec(config)
    wanted = f"{publish} {_version([bootstrap()])}"
    running_and_publish = '{{.State.Running}} {{index .Config.Labels "szejo.publish"}}'
    seen = _docker("container", "inspect", "--format", running_and_publish, CONTAINER)
    if seen.returncode == 0:
        running, _, label = seen.stdout.strip().partition(" ")
        if running == "true" and label == wanted:
            return
        _docker("rm", "-f", CONTAINER)
    started = _docker(
        "run",
        "-d",
        "--name",
        CONTAINER,
        "--restart",
        "unless-stopped",
        "--network",
        NETWORK,
        "--label",
        f"szejo.publish={wanted}",
        "-p",
        publish,
        "-p",
        f"127.0.0.1:{ADMIN_PORT}:{ADMIN_PORT}",
        "-v",
        f"{router_dir(paths).resolve()}:{MOUNT}:ro",
        ENVOY_IMAGE,
        "-c",
        f"{MOUNT}/envoy.json",
    )
    if started.returncode != 0:
        raise RouterError(f"the router did not start: {started.stderr.strip()}")


def apply(paths: SzejoPaths, config: HostConfig, routes: list[Route]) -> None:
    write(paths, config, routes)
    ensure_running(paths, config)
