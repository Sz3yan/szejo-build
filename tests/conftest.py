from __future__ import annotations

import os
from collections.abc import Iterator

import pytest

ALLOW_SKIPS = "SZEJO_ALLOW_SKIPS"


def fail_skip(report: pytest.TestReport | pytest.CollectReport) -> None:
    if not report.skipped or os.environ.get(ALLOW_SKIPS) == "1":
        return
    reason = report.longrepr[2] if isinstance(report.longrepr, tuple) else str(report.longrepr)
    report.outcome = "failed"
    report.longrepr = (
        f"skipped instead of run: {reason}. Run scripts/cloud-setup so it can run, "
        f"or set {ALLOW_SKIPS}=1 to see a partial result that cannot merge."
    )


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo[None]) -> Iterator[None]:
    report: pytest.TestReport = yield
    if not hasattr(report, "wasxfail") or report.when == "setup":
        fail_skip(report)
        if report.failed and hasattr(report, "wasxfail"):
            del report.wasxfail
    return report


@pytest.hookimpl(wrapper=True)
def pytest_make_collect_report(collector: pytest.Collector) -> Iterator[None]:
    report: pytest.CollectReport = yield
    fail_skip(report)
    return report
