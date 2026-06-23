"""The :class:`BenchmarkRunner` abstraction.

A runner binds three things together:

1. a **target** to assess,
2. a **connection** used to gather evidence, and
3. a **catalogue of checks** to evaluate.

The base class owns everything that is the same for every benchmark: profile-
level filtering, opening/closing the connection, per-check timing, turning
exceptions into ``ERROR`` results (so one broken check never aborts a run), and
degrading a connection failure into ``ERROR`` results for the whole catalogue.

Supporting a new technology (PostgreSQL, MySQL, an OS baseline, ...) means
writing a subclass that supplies ``get_checks()`` and ``build_context()`` plus a
matching connection and check catalogue. None of the orchestration or reporting
needs to change -- that is the point of the abstraction.
"""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from typing import ContextManager, Sequence

from ..checks.base import Check
from ..models import CheckOutcome, CheckResult, Status, Target


class BenchmarkRunner(ABC):
    # Subclasses set these.
    benchmark_id: str = ""        # stable key, e.g. "db2_v11_database"
    benchmark_name: str = ""      # human readable, e.g. "CIS IBM DB2 - Database"
    connection_kind: str = ""     # "host" | "db2" -- which connection it needs

    def __init__(self, target: Target, *, level: int = 2) -> None:
        self.target = target
        self.level = level

    # --- to implement in subclasses -------------------------------------- #
    @abstractmethod
    def get_checks(self) -> Sequence[Check]:
        """Return the full check catalogue for this benchmark."""

    @abstractmethod
    def build_context(self) -> ContextManager[object]:
        """Return a context manager that opens the connection, yields the context
        object passed to each check's ``evaluate``, and closes on exit.

        Subclasses typically implement this with ``@contextlib.contextmanager``.
        """

    # --- shared orchestration -------------------------------------------- #
    def selected_checks(self) -> list[Check]:
        """Catalogue filtered by the active CIS profile level."""
        return [c for c in self.get_checks() if c.level <= self.level]

    def run(self) -> list[CheckResult]:
        checks = self.selected_checks()
        results: list[CheckResult] = []
        try:
            with self.build_context() as ctx:
                for check in checks:
                    results.append(self._evaluate(check, ctx))
        except Exception as exc:  # connection/setup failure: fail the catalogue
            message = f"{type(exc).__name__}: {exc}"
            for check in checks:
                results.append(self._result(check, CheckOutcome.error(
                    f"connection error: {message}"), 0.0))
        return results

    def _evaluate(self, check: Check, ctx: object) -> CheckResult:
        start = time.perf_counter()
        try:
            outcome = check.evaluate(ctx)
        except Exception as exc:  # a single check blew up -- isolate it
            outcome = CheckOutcome.error(f"{type(exc).__name__}: {exc}")
        duration_ms = (time.perf_counter() - start) * 1000.0
        return self._result(check, outcome, duration_ms)

    def _result(self, check: Check, outcome: CheckOutcome, duration_ms: float) -> CheckResult:
        return CheckResult.build(
            check, outcome,
            target=self.target.name,
            benchmark_id=self.benchmark_id,
            benchmark_name=self.benchmark_name,
            duration_ms=duration_ms,
        )
