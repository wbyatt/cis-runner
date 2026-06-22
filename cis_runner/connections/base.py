"""Connection abstractions.

A *connection* is how a runner gathers evidence from a target. Two families are
defined here:

* :class:`HostConnection` -- run shell commands on an OS host (used by host /
  filesystem checks).
* :class:`Db2Connection`  -- run SQL and read configuration from a DB2 database
  (used by database / instance checks).

Both are abstract. Concrete implementations live alongside this module
(:mod:`ssh`, :mod:`db2`). Adding support for a new database engine means adding a
new ``*Connection`` here -- e.g. a ``PostgresConnection`` exposing the same shape
of helpers a PostgreSQL check catalogue would need.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any


@dataclass
class CommandResult:
    """Result of running a single shell command on a host."""

    command: str
    exit_code: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.exit_code == 0

    @property
    def out(self) -> str:
        """Stripped stdout -- the common case for parsing single values."""
        return self.stdout.strip()


class HostConnection(ABC):
    """Runs shell commands on a host (typically over SSH)."""

    @abstractmethod
    def open(self) -> None:
        ...

    @abstractmethod
    def close(self) -> None:
        ...

    @abstractmethod
    def run(self, command: str, *, timeout: float = 30.0) -> CommandResult:
        ...

    def __enter__(self) -> "HostConnection":
        self.open()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


class Db2Connection(ABC):
    """Runs SQL and reads configuration from a DB2 database."""

    @abstractmethod
    def open(self) -> None:
        ...

    @abstractmethod
    def close(self) -> None:
        ...

    @abstractmethod
    def query(self, sql: str) -> list[dict[str, Any]]:
        """Run a SELECT and return rows as upper-cased-key dicts."""

    @abstractmethod
    def get_dbm_cfg(self) -> dict[str, str]:
        """Database manager (instance) configuration as ``NAME -> value``."""

    @abstractmethod
    def get_db_cfg(self) -> dict[str, str]:
        """Database configuration as ``NAME -> value``."""

    @abstractmethod
    def get_registry(self) -> dict[str, str]:
        """DB2 registry variables as ``NAME -> value``."""

    def __enter__(self) -> "Db2Connection":
        self.open()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
