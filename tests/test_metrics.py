from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from szejo import metrics, previews, production
from szejo.discovery import SzejoPaths, find_szejo_paths
from szejo.metrics import MetricsError

REPO_ROOT = Path(__file__).resolve().parents[1]
PROD = "szejo-demo-prod-aaaaaaa"
PREVIEW = "szejo-demo-new-login-123abc"


def _prom(project: str, total: int, errors: int, buckets: dict[str, int]) -> str:
    name = f'envoy_cluster_name="{project}"'
    lines = [
        "# TYPE envoy_cluster_upstream_rq_total counter",
        f"envoy_cluster_upstream_rq_total{{{name}}} {total}",
        f'envoy_cluster_upstream_rq_xx{{envoy_response_code_class="2",{name}}} {total - errors}',
        f'envoy_cluster_upstream_rq_xx{{envoy_response_code_class="5",{name}}} {errors}',
    ]
    lines += [
        f'envoy_cluster_upstream_rq_time_bucket{{{name},le="{le}"}} {count}'
        for le, count in buckets.items()
    ]
    lines.append(f"envoy_cluster_upstream_rq_time_sum{{{name}}} NaN")
    lines.append('envoy_cluster_upstream_rq_total{envoy_cluster_name="other"} 9')
    return "\n".join(lines) + "\n"


@pytest.fixture
def paths(tmp_path: Path) -> SzejoPaths:
    root = tmp_path / "host"
    root.mkdir()
    shutil.copytree(REPO_ROOT / ".szejo" / "schemas", root / ".szejo" / "schemas")
    return find_szejo_paths(root)


def test_parse_keeps_only_szejo_clusters() -> None:
    parsed = metrics.parse_envoy(_prom(PROD, 10, 1, {"10": 4, "25": 9, "+Inf": 10}))
    assert parsed == {
        PROD: {"rq": 10.0, "5xx": 1.0, "buckets": {"10": 4.0, "25": 9.0, "+Inf": 10.0}}
    }


def test_quantiles_interpolate_inside_a_bucket() -> None:
    buckets = {"10": 50.0, "20": 100.0, "+Inf": 100.0}
    assert metrics.quantile(buckets, 0.5) == 10.0
    assert metrics.quantile(buckets, 0.75) == 15.0
    assert metrics.quantile({"+Inf": 0.0}, 0.5) is None


def test_metrics_show_the_window_for_production_and_previews(
    paths: SzejoPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    production.save(paths, "demo", {"current": {"commit": "a" * 40, "project": PROD, "port": 8080}})
    previews.save_registry(
        paths, {PREVIEW: {"app": "demo", "branch": "new-login", "commit": "f" * 40}}
    )
    start = datetime(2026, 12, 12, 5, 0, tzinfo=UTC)
    readings = [
        (start - timedelta(hours=3), 5, 0, {"10": 5, "100": 5, "+Inf": 5}),
        (start, 100, 0, {"10": 50, "100": 100, "+Inf": 100}),
        (start + timedelta(minutes=30), 300, 2, {"10": 150, "100": 300, "+Inf": 300}),
    ]
    for moment, total, errors, buckets in readings:
        metrics.sample(
            paths,
            fetch=lambda t=total, e=errors, b=buckets: _prom(PROD, t, e, b),
            stats=lambda: {PROD: {"cpu": 3.2, "mem": 61.0 * 1024**2}},
            now=lambda m=moment: m,
        )
    monkeypatch.setattr(metrics, "_now", lambda: start + timedelta(minutes=31))
    lines = metrics.metric_lines(paths, "demo", timedelta(hours=1))
    assert lines[0] == (
        "demo  production  aaaaaaa  req    200   errors  1.0%   p50   10ms   p95   91ms"
        "   cpu 3%   mem 61 MB"
    )
    assert lines[1] == "      new-login   fffffff  no samples yet"
    assert lines[2].startswith("last 1h, sampled every 30s")


def test_a_router_restart_does_not_give_negative_counts() -> None:
    samples = [
        {"at": "x", "clusters": {PROD: {"rq": 500.0, "5xx": 5.0, "buckets": {}}}},
        {"at": "y", "clusters": {PROD: {"rq": 20.0, "5xx": 0.0, "buckets": {}}}},
    ]
    window = metrics.window(samples, PROD)
    assert window is not None and window["rq"] == 20.0 and window["errors"] == 0.0


def test_samples_older_than_seven_days_are_deleted(paths: SzejoPaths) -> None:
    old = datetime(2026, 12, 1, tzinfo=UTC)
    for day in (old, old + timedelta(days=8)):
        metrics.sample(paths, fetch=lambda: "", stats=lambda: {}, now=lambda d=day: d)
    names = sorted(p.name for p in metrics.metrics_dir(paths).iterdir())
    assert names == ["2026-12-09.jsonl"]
    record = json.loads((metrics.metrics_dir(paths) / names[0]).read_text().splitlines()[0])
    assert record == {"at": "2026-12-09T00:00:00Z", "clusters": {}, "containers": {}}


@pytest.mark.parametrize(
    ("text", "span"),
    [("30m", timedelta(minutes=30)), ("6h", timedelta(hours=6)), ("7d", timedelta(days=7))],
)
def test_since_accepts_minutes_hours_and_days(text: str, span: timedelta) -> None:
    assert metrics.parse_since(text) == span


@pytest.mark.parametrize("text", ["8d", "0h", "an hour", "5s"])
def test_since_refuses_what_is_not_kept(text: str) -> None:
    with pytest.raises(MetricsError):
        metrics.parse_since(text)


def test_nothing_running_says_what_to_do(paths: SzejoPaths) -> None:
    assert metrics.metric_lines(paths, "demo", timedelta(hours=1)) == [
        "demo has nothing running: push a branch or szejo promote demo <branch>"
    ]
    assert metrics.watch_hook(paths) == []


def test_docker_memory_units() -> None:
    assert metrics._bytes("61.5MiB ") == 61.5 * 1024**2
    assert metrics._bytes("1.2GiB") == 1.2 * 1024**3
    assert metrics._bytes("??") == 0.0
