"""Benchmark runners and the runner registry.

``BENCHMARK_RUNNERS`` maps a benchmark id to its runner class. Register a new
benchmark by adding its class to ``_RUNNER_CLASSES`` below; the CLI, config
validation and reporting all read from this registry.

Benchmarks are split by DB2 major version: ``db2_v11_*`` are the transcribed CIS
IBM Db2 11 catalogues; ``db2_v12_*`` are scaffolds for the not-yet-published v12
benchmark.
"""

from __future__ import annotations

from .base import BenchmarkRunner
from .db2_database import (
    Db2V11DatabaseBenchmarkRunner,
    Db2V12DatabaseBenchmarkRunner,
)
from .db2_host import (
    Db2V11HostBenchmarkRunner,
    Db2V12HostBenchmarkRunner,
)

_RUNNER_CLASSES: tuple[type[BenchmarkRunner], ...] = (
    Db2V11HostBenchmarkRunner,
    Db2V11DatabaseBenchmarkRunner,
    Db2V12HostBenchmarkRunner,
    Db2V12DatabaseBenchmarkRunner,
)

BENCHMARK_RUNNERS: dict[str, type[BenchmarkRunner]] = {
    cls.benchmark_id: cls for cls in _RUNNER_CLASSES
}

__all__ = [
    "BenchmarkRunner",
    "Db2V11HostBenchmarkRunner",
    "Db2V11DatabaseBenchmarkRunner",
    "Db2V12HostBenchmarkRunner",
    "Db2V12DatabaseBenchmarkRunner",
    "BENCHMARK_RUNNERS",
]
