"""Benchmark runners and the runner registry.

``BENCHMARK_RUNNERS`` maps a benchmark id to its runner class. Register a new
benchmark by adding one line here; the CLI, config validation and reporting all
read from this registry.
"""

from __future__ import annotations

from .base import BenchmarkRunner
from .db2_database import Db2DatabaseBenchmarkRunner
from .db2_host import Db2HostBenchmarkRunner

BENCHMARK_RUNNERS: dict[str, type[BenchmarkRunner]] = {
    Db2HostBenchmarkRunner.benchmark_id: Db2HostBenchmarkRunner,
    Db2DatabaseBenchmarkRunner.benchmark_id: Db2DatabaseBenchmarkRunner,
}

__all__ = [
    "BenchmarkRunner",
    "Db2HostBenchmarkRunner",
    "Db2DatabaseBenchmarkRunner",
    "BENCHMARK_RUNNERS",
]
