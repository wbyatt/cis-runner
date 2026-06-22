"""Reporting foundations: aggregation helpers and the reporter interface.

Reporters consume the flat ``list[CheckResult]`` produced by a scan and render
it. Adding an output format (HTML, SARIF, JSON, ...) means implementing one
:class:`Reporter` subclass; the data model and aggregation helpers are shared.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections import OrderedDict
from dataclasses import dataclass
from typing import Iterable

from ..models import CheckResult, RunSummary, Status

# Order findings/sections by severity for stable, useful report ordering.
_SEVERITY_RANK = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}


def severity_rank(result: CheckResult) -> int:
    return _SEVERITY_RANK.get(result.severity.value, 9)


@dataclass
class Group:
    """Results for a single (target, benchmark) pair plus their summary."""

    target: str
    benchmark_id: str
    benchmark_name: str
    results: list[CheckResult]

    @property
    def summary(self) -> RunSummary:
        return RunSummary.from_results(self.results)

    @property
    def findings(self) -> list[CheckResult]:
        """FAIL/ERROR results, ordered by severity then id."""
        items = [r for r in self.results if r.status.is_finding()]
        return sorted(items, key=lambda r: (severity_rank(r), r.check_id))

    @property
    def manual(self) -> list[CheckResult]:
        return [r for r in self.results if r.status == Status.MANUAL]


def group_results(results: Iterable[CheckResult]) -> list[Group]:
    """Group a flat result list by (target, benchmark), preserving first-seen
    order of targets and benchmarks."""
    buckets: "OrderedDict[tuple[str, str], Group]" = OrderedDict()
    for r in results:
        key = (r.target, r.benchmark_id)
        if key not in buckets:
            buckets[key] = Group(r.target, r.benchmark_id, r.benchmark_name, [])
        buckets[key].results.append(r)
    return list(buckets.values())


class Reporter(ABC):
    """Renders scan results to a string."""

    #: default file extension used when writing to disk
    extension: str = "txt"

    @abstractmethod
    def render(self, results: list[CheckResult]) -> str:
        ...

    def write(self, results: list[CheckResult], path) -> None:
        from pathlib import Path

        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.render(results), encoding="utf-8")
