from __future__ import annotations

import os
from collections.abc import Iterator

import pytest

ALLOW_SKIPS = "SZEJO_ALLOW_SKIPS"


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo[None]) -> Iterator[None]:
    report: pytest.TestReport = yield
    if not report.skipped or hasattr(report, "wasxfail"):
        return report
    if item.get_closest_marker("bot") is not None or os.environ.get(ALLOW_SKIPS) == "1":
        return report
    reason = report.longrepr[2] if isinstance(report.longrepr, tuple) else str(report.longrepr)
    report.outcome = "failed"
    report.longrepr = (
        f"skipped instead of run: {reason}. Run scripts/cloud-setup so it can run, "
        f"or set {ALLOW_SKIPS}=1 to see a partial result that cannot merge."
    )
    return report
