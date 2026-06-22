"""Check definition and the evaluation contexts checks run against.

A :class:`Check` is pure data: catalogue metadata plus an ``evaluate`` callable.
Keeping checks as data (rather than one class per recommendation) means the
hundreds of CIS items can be expressed compactly with the factory helpers in
:mod:`cis_runner.checks.helpers`, while still allowing a bespoke ``evaluate``
function whenever a check needs custom logic.

The ``evaluate`` callable receives a *context* object supplied by the runner.
Each runner family has its own context shape:

* :class:`HostContext`  -- filesystem / OS checks (wraps a HostConnection)
* :class:`Db2DbContext`  -- database / instance checks (wraps a Db2Connection)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from ..connections.base import CommandResult, Db2Connection, HostConnection
from ..models import CheckOutcome, Severity, Target


@dataclass
class Check:
    """One CIS recommendation."""

    id: str                                   # e.g. "4.1" / "3.2"
    title: str
    section: str
    rationale: str
    remediation: str
    evaluate: Callable[[object], CheckOutcome]
    level: int = 1                            # CIS profile level (1 or 2)
    severity: Severity = Severity.MEDIUM
    automated: bool = True                    # False => manual recommendation


# --------------------------------------------------------------------------- #
# Contexts
# --------------------------------------------------------------------------- #
@dataclass
class HostContext:
    """Passed to host checks. Exposes the connection plus the resolved DB2
    filesystem layout so checks don't have to re-derive paths."""

    target: Target
    connection: HostConnection
    instance_owner: str
    instance_home: str
    install_path: str

    def run(self, command: str) -> CommandResult:
        return self.connection.run(command)

    @property
    def sqllib(self) -> str:
        return f"{self.instance_home.rstrip('/')}/sqllib"

    def as_owner(self, command: str) -> str:
        """Wrap a command so it runs in the instance owner's environment."""
        escaped = command.replace("'", "'\\''")
        return f"su - {self.instance_owner} -c '{escaped}'"


@dataclass
class Db2DbContext:
    """Passed to database checks. Config/registry are pre-loaded once per target
    so individual checks are cheap lookups, not round-trips."""

    target: Target
    connection: Db2Connection
    dbm_cfg: dict[str, str] = field(default_factory=dict)
    db_cfg: dict[str, str] = field(default_factory=dict)
    registry: dict[str, str] = field(default_factory=dict)

    def dbm(self, name: str, default: str = "") -> str:
        return self.dbm_cfg.get(name.upper(), default)

    def db(self, name: str, default: str = "") -> str:
        return self.db_cfg.get(name.upper(), default)

    def reg(self, name: str, default: str = "") -> str:
        return self.registry.get(name.upper(), default)

    def query(self, sql: str):
        return self.connection.query(sql)
