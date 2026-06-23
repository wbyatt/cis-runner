"""DB2 database / instance benchmark runners (v11 and v12).

Both versions share the same ``ibm_db`` transport and the same database-context
build (config pulled once, then cheap per-check lookups); they differ only in
which catalogue they evaluate and their identity. The shared behaviour lives in
:class:`_Db2DatabaseRunnerBase`; each version is a thin subclass.
"""

from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator, Sequence

from ..checks.base import Check, Db2DbContext
from ..checks.db2_v11_database_checks import DB2_V11_DATABASE_CHECKS
from ..checks.db2_v12_database_checks import DB2_V12_DATABASE_CHECKS
from ..connections.base import Db2Connection
from ..models import Target
from .base import BenchmarkRunner


class _Db2DatabaseRunnerBase(BenchmarkRunner):
    """Shared database-benchmark behaviour. Version subclasses set
    ``benchmark_id``, ``benchmark_name`` and ``checks``; the context build is
    identical."""

    connection_kind = "db2"
    checks: Sequence[Check] = ()

    def __init__(self, target: Target, connection: Db2Connection, *, level: int = 2) -> None:
        super().__init__(target, level=level)
        self.connection = connection

    def get_checks(self) -> Sequence[Check]:
        return self.checks

    @contextmanager
    def build_context(self) -> Iterator[Db2DbContext]:
        self.connection.open()
        try:
            # Pull config once; individual checks then become cheap lookups.
            ctx = Db2DbContext(
                target=self.target,
                connection=self.connection,
                dbm_cfg=self.connection.get_dbm_cfg(),
                db_cfg=self.connection.get_db_cfg(),
                registry=self.connection.get_registry(),
            )
            yield ctx
        finally:
            self.connection.close()


class Db2V11DatabaseBenchmarkRunner(_Db2DatabaseRunnerBase):
    benchmark_id = "db2_v11_database"
    benchmark_name = "CIS IBM DB2 v11 - Database & Instance"
    checks = DB2_V11_DATABASE_CHECKS


class Db2V12DatabaseBenchmarkRunner(_Db2DatabaseRunnerBase):
    benchmark_id = "db2_v12_database"
    benchmark_name = "CIS IBM DB2 v12 - Database & Instance"
    checks = DB2_V12_DATABASE_CHECKS
