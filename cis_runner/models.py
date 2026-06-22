"""Core data model shared across the whole runner.

These types are deliberately technology-agnostic. They describe *what* a
benchmark check is and *what happened* when it ran -- nothing in here knows
about DB2, SSH or PostgreSQL. That keeps the model reusable when the system is
extended with new :class:`~cis_runner.runners.base.BenchmarkRunner` subclasses.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Status(str, Enum):
    """Outcome of a single check.

    Subclassing :class:`str` makes the members trivially serialisable to CSV /
    JSON and printable, while still being a real enum for comparisons.
    """

    PASS = "PASS"
    FAIL = "FAIL"
    ERROR = "ERROR"          # the check could not be evaluated (exception/no data)
    MANUAL = "MANUAL"        # requires human verification -- reported, never auto-passed
    NOT_APPLICABLE = "NA"    # check does not apply to this target
    SKIPPED = "SKIPPED"      # filtered out before running (e.g. by profile level)

    def is_finding(self) -> bool:
        """True for statuses that belong in the failure report."""
        return self in (Status.FAIL, Status.ERROR)


class Severity(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


# --------------------------------------------------------------------------- #
# Targets
# --------------------------------------------------------------------------- #
@dataclass
class SSHConfig:
    """How to reach a host over SSH for OS-level checks."""

    host: str
    port: int = 22
    username: str = "root"
    password: Optional[str] = None
    key_filename: Optional[str] = None
    timeout: float = 30.0


@dataclass
class Db2Config:
    """How to reach a DB2 database for instance/database-level checks."""

    host: str
    port: int = 50000
    database: str = ""
    username: str = ""
    password: Optional[str] = None
    instance: str = "db2inst1"
    timeout: float = 30.0


@dataclass
class Target:
    """A single system to assess.

    A target may carry SSH details (host checks), DB2 details (database checks)
    or both. The host-layout fields describe where DB2 lives on disk so the
    OS-level checks know what to stat -- they vary by install type and image.
    """

    name: str
    ssh: Optional[SSHConfig] = None
    db2: Optional[Db2Config] = None

    # Filesystem layout used by host checks.
    instance_owner: str = "db2inst1"
    instance_home: str = "/database/config/db2inst1"
    install_path: str = "/opt/ibm/db2/V11.5"

    # Which benchmarks to run for this target; empty => use the run-wide default.
    benchmarks: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------- #
# Check outcome / result
# --------------------------------------------------------------------------- #
@dataclass
class CheckOutcome:
    """The verdict a check returns. Intentionally small -- a check only decides
    pass/fail and supplies the evidence; all the catalogue metadata lives on the
    :class:`~cis_runner.checks.base.Check` and is merged in by the runner."""

    status: Status
    expected: str = ""
    actual: str = ""
    evidence: str = ""
    message: str = ""

    @classmethod
    def passed(cls, *, expected: str = "", actual: str = "", evidence: str = "") -> "CheckOutcome":
        return cls(Status.PASS, expected=expected, actual=actual, evidence=evidence)

    @classmethod
    def failed(cls, *, expected: str = "", actual: str = "", evidence: str = "",
               message: str = "") -> "CheckOutcome":
        return cls(Status.FAIL, expected=expected, actual=actual, evidence=evidence, message=message)

    @classmethod
    def error(cls, message: str, *, evidence: str = "") -> "CheckOutcome":
        return cls(Status.ERROR, message=message, evidence=evidence)

    @classmethod
    def manual(cls, message: str = "Requires manual verification") -> "CheckOutcome":
        return cls(Status.MANUAL, message=message)

    @classmethod
    def not_applicable(cls, message: str = "") -> "CheckOutcome":
        return cls(Status.NOT_APPLICABLE, message=message)


@dataclass
class CheckResult:
    """A fully-resolved result: check metadata + outcome + run context.

    The check catalogue metadata is flattened in here so reporters never need to
    hold a reference back to the :class:`Check` definition object.
    """

    check_id: str
    title: str
    section: str
    level: int
    severity: Severity
    automated: bool
    rationale: str
    remediation: str

    status: Status
    expected: str
    actual: str
    evidence: str
    message: str

    duration_ms: float
    target: str
    benchmark_id: str
    benchmark_name: str
    error: Optional[str] = None

    @classmethod
    def build(cls, check, outcome: CheckOutcome, *, target: str, benchmark_id: str,
              benchmark_name: str, duration_ms: float) -> "CheckResult":
        return cls(
            check_id=check.id,
            title=check.title,
            section=check.section,
            level=check.level,
            severity=check.severity,
            automated=check.automated,
            rationale=check.rationale,
            remediation=check.remediation,
            status=outcome.status,
            expected=outcome.expected,
            actual=outcome.actual,
            evidence=outcome.evidence,
            message=outcome.message,
            duration_ms=duration_ms,
            target=target,
            benchmark_id=benchmark_id,
            benchmark_name=benchmark_name,
            error=outcome.message if outcome.status == Status.ERROR else None,
        )


@dataclass
class RunSummary:
    """Aggregated counts for a slice of results (per target/benchmark or total)."""

    total: int = 0
    passed: int = 0
    failed: int = 0
    error: int = 0
    manual: int = 0
    not_applicable: int = 0
    skipped: int = 0

    def add(self, status: Status) -> None:
        self.total += 1
        mapping = {
            Status.PASS: "passed",
            Status.FAIL: "failed",
            Status.ERROR: "error",
            Status.MANUAL: "manual",
            Status.NOT_APPLICABLE: "not_applicable",
            Status.SKIPPED: "skipped",
        }
        setattr(self, mapping[status], getattr(self, mapping[status]) + 1)

    @property
    def scored(self) -> int:
        """Number of automatically scored checks (pass + fail)."""
        return self.passed + self.failed

    @property
    def score_pct(self) -> Optional[float]:
        """Percentage of scored checks that passed, or None if nothing scored."""
        if self.scored == 0:
            return None
        return round(100.0 * self.passed / self.scored, 1)

    @classmethod
    def from_results(cls, results: list[CheckResult]) -> "RunSummary":
        summary = cls()
        for r in results:
            summary.add(r.status)
        return summary
