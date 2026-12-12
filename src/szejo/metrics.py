from __future__ import annotations

import json
import re
import subprocess
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from szejo import apps, previews, production, router
from szejo.apps import AppError
from szejo.discovery import SzejoDiscoveryError, SzejoPaths, find_szejo_paths
from szejo.schemautil import ContractError

KEEP_DAYS = 7
SAMPLE = re.compile(r"^(envoy_cluster_[a-z_]+)\{([^}]*)\}\s+([0-9.eE+-]+|NaN)$")
LABEL = re.compile(r'(\w+)="([^"]*)"')
CODE_CLASS = "envoy_response_code_class"
UNITS = {"b": 1, "kib": 1024, "mib": 1024**2, "gib": 1024**3, "kb": 1000, "mb": 1000**2}

Fetch = Callable[[], str]
Stats = Callable[[], dict[str, dict[str, float]]]


class MetricsError(Exception):
    pass


def metrics_dir(paths: SzejoPaths) -> Path:
    return paths.szejo_dir / "state" / "metrics"


def fetch_envoy() -> str:
    url = f"http://127.0.0.1:{router.ADMIN_PORT}/stats/prometheus"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=3) as response:
            return bytes(response.read()).decode("utf-8", "replace")
    except (urllib.error.URLError, OSError) as exc:
        raise MetricsError(f"the router's stats are not reachable: {exc}") from exc


def parse_envoy(text: str) -> dict[str, dict[str, Any]]:
    clusters: dict[str, dict[str, Any]] = {}
    for line in text.splitlines():
        match = SAMPLE.match(line.strip())
        if not match or match.group(3) == "NaN":
            continue
        name, labels, value = match.group(1), dict(LABEL.findall(match.group(2))), match.group(3)
        cluster = labels.get("envoy_cluster_name")
        if not cluster or not cluster.startswith("szejo-"):
            continue
        entry = clusters.setdefault(cluster, {"rq": 0.0, "5xx": 0.0, "buckets": {}})
        if name == "envoy_cluster_upstream_rq_total":
            entry["rq"] = float(value)
        elif (
            name == "envoy_cluster_upstream_rq_xx"
            and labels.get("envoy_response_code_class") == "5"
        ):
            entry["5xx"] = float(value)
        elif name == "envoy_cluster_upstream_rq_time_bucket" and "le" in labels:
            entry["buckets"][labels["le"]] = float(value)
    return clusters


def _bytes(text: str) -> float:
    match = re.match(r"^\s*([0-9.]+)\s*([A-Za-z]+)", text)
    if not match:
        return 0.0
    return float(match.group(1)) * UNITS.get(match.group(2).lower(), 1)


def docker_stats() -> dict[str, dict[str, float]]:
    def run(args: list[str]) -> str:
        try:
            result = subprocess.run(
                ["docker", *args], capture_output=True, text=True, timeout=30, check=False
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise MetricsError(f"docker could not run: {exc}") from exc
        if result.returncode != 0:
            raise MetricsError(result.stderr.strip() or "docker failed")
        return result.stdout

    projects: dict[str, str] = {}
    for line in run(
        ["ps", "--format", '{{.Names}}\t{{.Label "com.docker.compose.project"}}']
    ).splitlines():
        name, _, owner = line.partition("\t")
        if owner.startswith("szejo-"):
            projects[name] = owner
    if not projects:
        return {}
    usage: dict[str, dict[str, float]] = {}
    out = run(["stats", "--no-stream", "--format", "{{json .}}", *sorted(projects)])
    for line in out.splitlines():
        row = json.loads(line)
        found = projects.get(str(row.get("Name")))
        if found is None:
            continue
        entry = usage.setdefault(found, {"cpu": 0.0, "mem": 0.0})
        entry["cpu"] += float(str(row.get("CPUPerc", "0")).rstrip("%") or 0)
        entry["mem"] += _bytes(str(row.get("MemUsage", "0B")).split("/")[0])
    return usage


def _now() -> datetime:
    return datetime.now(UTC)


def sample(
    paths: SzejoPaths,
    *,
    fetch: Fetch = fetch_envoy,
    stats: Stats = docker_stats,
    now: Callable[[], datetime] = _now,
) -> None:
    moment = now()
    record = {
        "at": moment.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "clusters": parse_envoy(fetch()),
        "containers": stats(),
    }
    directory = metrics_dir(paths)
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / f"{moment:%Y-%m-%d}.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")
    cutoff = (moment - timedelta(days=KEEP_DAYS)).strftime("%Y-%m-%d")
    for old in directory.glob("*.jsonl"):
        if old.stem < cutoff:
            old.unlink()


def load_samples(paths: SzejoPaths, since: datetime) -> list[dict[str, Any]]:
    directory = metrics_dir(paths)
    if not directory.is_dir():
        return []
    stamp = since.strftime("%Y-%m-%dT%H:%M:%SZ")
    found: list[dict[str, Any]] = []
    for path in sorted(directory.glob("*.jsonl")):
        if path.stem < since.strftime("%Y-%m-%d"):
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(record, dict) and str(record.get("at", "")) >= stamp:
                found.append(record)
    return found


def _delta(first: float, last: float) -> float:
    return last - first if last >= first else last


def quantile(buckets: dict[str, float], q: float) -> float | None:
    edges = sorted(
        ((float("inf") if le == "+Inf" else float(le), count) for le, count in buckets.items()),
        key=lambda item: item[0],
    )
    if not edges or edges[-1][1] <= 0:
        return None
    target = q * edges[-1][1]
    lower, below = 0.0, 0.0
    for upper, count in edges:
        if count >= target:
            if upper == float("inf"):
                return lower
            width = count - below
            share = (target - below) / width if width else 1.0
            return lower + (upper - lower) * share
        lower, below = upper, count
    return lower


def window(samples: list[dict[str, Any]], project: str) -> dict[str, Any] | None:
    seen = [s for s in samples if project in s.get("clusters", {})]
    usage = [s["containers"][project] for s in samples if project in s.get("containers", {})]
    if not seen and not usage:
        return None
    result: dict[str, Any] = {"rq": 0.0, "errors": None, "p50": None, "p95": None}
    if seen:
        first, last = seen[0]["clusters"][project], seen[-1]["clusters"][project]
        if len(seen) == 1:
            first = {"rq": 0.0, "5xx": 0.0, "buckets": {}}
        rq = _delta(first.get("rq", 0.0), last.get("rq", 0.0))
        errors = _delta(first.get("5xx", 0.0), last.get("5xx", 0.0))
        buckets = {
            le: _delta(first.get("buckets", {}).get(le, 0.0), count)
            for le, count in last.get("buckets", {}).items()
        }
        result.update(
            rq=rq,
            errors=(errors / rq * 100) if rq else None,
            p50=quantile(buckets, 0.5),
            p95=quantile(buckets, 0.95),
        )
    if usage:
        result["cpu"] = usage[-1].get("cpu", 0.0)
        result["mem"] = usage[-1].get("mem", 0.0)
    return result


def _ms(value: float | None) -> str:
    return "-" if value is None else f"{value:.0f}ms"


def _row(label: str, sha: str, data: dict[str, Any] | None) -> str:
    if data is None:
        return f"{label}  {sha}  no samples yet"
    errors = "-" if data["errors"] is None else f"{data['errors']:.1f}%"
    parts = [
        f"req {int(data['rq']):>6,}",
        f"errors {errors:>5}",
        f"p50 {_ms(data['p50']):>6}",
        f"p95 {_ms(data['p95']):>6}",
    ]
    if "cpu" in data:
        parts += [f"cpu {data['cpu']:.0f}%", f"mem {data['mem'] / 1024**2:.0f} MB"]
    return f"{label}  {sha}  " + "   ".join(parts)


def metric_lines(paths: SzejoPaths, app: str, since: timedelta) -> list[str]:
    samples = load_samples(paths, _now() - since)
    targets: list[tuple[str, str, str]] = []
    current = production.load(paths, app).get("current")
    if isinstance(current, dict):
        targets.append(("production", current["commit"][:7], current["project"]))
    for project, entry in sorted(previews.load_registry(paths).items()):
        if entry.get("app") == app:
            targets.append((str(entry["branch"]), str(entry["commit"])[:7], project))
    if not targets:
        return [f"{app} has nothing running: push a branch or szejo promote {app} <branch>"]
    width = max(len(label) for label, _, _ in targets)
    lines = []
    for index, (label, sha, project) in enumerate(targets):
        head = app if index == 0 else " " * len(app)
        lines.append(f"{head}  " + _row(label.ljust(width), sha, window(samples, project)))
    span = (
        f"{int(since.total_seconds() // 3600)}h"
        if since >= timedelta(hours=1)
        else (f"{int(since.total_seconds() // 60)}m")
    )
    lines.append(f"last {span}, sampled every 30s while szejo watch runs, kept {KEEP_DAYS} days")
    return lines


def parse_since(text: str) -> timedelta:
    match = re.fullmatch(r"(\d+)([mhd])", text.strip())
    if not match:
        raise MetricsError(f"{text!r} is not like 30m, 6h or 7d")
    amount = int(match.group(1))
    span = {"m": timedelta(minutes=amount), "h": timedelta(hours=amount)}.get(
        match.group(2), timedelta(days=amount)
    )
    if span > timedelta(days=KEEP_DAYS) or span <= timedelta(0):
        raise MetricsError(f"--since goes back at most {KEEP_DAYS} days")
    return span


def watch_hook(paths: SzejoPaths) -> list[str]:
    if not previews.load_registry(paths) and not production.apps_with_releases(paths):
        return []
    try:
        sample(paths)
    except MetricsError as exc:
        return [f"metrics: {exc}"]
    return []


def cmd_metrics(app: str, since: str) -> int:
    try:
        paths = find_szejo_paths()
        if app not in {a.name for a in apps.load_apps(paths)}:
            raise MetricsError(f"no app called {app!r}: run szejo status")
        print("\n".join(metric_lines(paths, app, parse_since(since))))
    except (MetricsError, AppError, ContractError, SzejoDiscoveryError, OSError) as exc:
        print(f"metrics: {exc}", file=sys.stderr)
        return 1
    return 0
