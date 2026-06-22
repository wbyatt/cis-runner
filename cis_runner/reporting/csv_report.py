"""Dense CSV report: one row per check, every status, full detail.

This is the complete machine-readable record of a scan -- suitable for diffing
between runs, loading into a spreadsheet/BI tool, or feeding a compliance
pipeline. Emitted only when ``--full-report`` is passed.
"""

from __future__ import annotations

import csv
import io

from ..models import CheckResult
from .base import Reporter

_COLUMNS = [
    "target",
    "benchmark_id",
    "benchmark_name",
    "check_id",
    "title",
    "section",
    "level",
    "severity",
    "automated",
    "status",
    "expected",
    "actual",
    "evidence",
    "message",
    "rationale",
    "remediation",
    "duration_ms",
]


def _flatten(value: str) -> str:
    """Collapse newlines/tabs so each result stays on one CSV row."""
    return " ".join(str(value).split())


class CSVReporter(Reporter):
    extension = "csv"

    def render(self, results: list[CheckResult]) -> str:
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=_COLUMNS, lineterminator="\n",
                                quoting=csv.QUOTE_MINIMAL)
        writer.writeheader()
        for r in results:
            writer.writerow({
                "target": r.target,
                "benchmark_id": r.benchmark_id,
                "benchmark_name": r.benchmark_name,
                "check_id": r.check_id,
                "title": r.title,
                "section": r.section,
                "level": r.level,
                "severity": r.severity.value,
                "automated": "yes" if r.automated else "no",
                "status": r.status.value,
                "expected": _flatten(r.expected),
                "actual": _flatten(r.actual),
                "evidence": _flatten(r.evidence),
                "message": _flatten(r.message),
                "rationale": _flatten(r.rationale),
                "remediation": _flatten(r.remediation),
                "duration_ms": f"{r.duration_ms:.1f}",
            })
        return buf.getvalue()
