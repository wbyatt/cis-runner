"""Scan orchestration: run the requested benchmarks against the targets.

Ties targets, the runner registry and the connection builder together. It is
deliberately small so it is easy to reason about: for every (target, benchmark)
it opens a real connection and runs the benchmark.
"""

from __future__ import annotations

import logging
from typing import Sequence

from .connections import factory
from .models import CheckResult, Target
from .runners import BENCHMARK_RUNNERS

log = logging.getLogger(__name__)


def resolve_benchmarks(target: Target, default: Sequence[str]) -> list[str]:
    """Benchmarks to run for a target: its own list, else the run-wide default."""
    chosen = target.benchmarks or list(default)
    unknown = [b for b in chosen if b not in BENCHMARK_RUNNERS]
    if unknown:
        raise ValueError(f"unknown benchmark(s) {unknown} for target {target.name!r}; "
                         f"known: {sorted(BENCHMARK_RUNNERS)}")
    return chosen


def run_benchmark(target: Target, benchmark_id: str, *, level: int = 2) -> list[CheckResult]:
    runner_cls = BENCHMARK_RUNNERS[benchmark_id]
    connection = factory.build_connection(target, runner_cls.connection_kind)
    runner = runner_cls(target, connection, level=level)
    log.info("running %s against %s", benchmark_id, target.name)
    return runner.run()


def scan(targets: Sequence[Target], *, benchmarks: Sequence[str],
         level: int = 2) -> list[CheckResult]:
    """Run all requested benchmarks across all targets, returning a flat list of
    results. A connection failure for one (target, benchmark) is surfaced as
    ERROR results by the runner -- it never aborts the whole scan."""
    results: list[CheckResult] = []
    for target in targets:
        for benchmark_id in resolve_benchmarks(target, benchmarks):
            results.extend(run_benchmark(target, benchmark_id, level=level))
    return results
