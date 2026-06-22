"""DB2 database / instance benchmark runner."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator, Sequence

from ..checks.base import Check, Db2DbContext
from ..checks.db2_database_checks import DB2_DATABASE_CHECKS
from ..connections.base import Db2Connection
from ..models import Target
from .base import BenchmarkRunner


class Db2DatabaseBenchmarkRunner(BenchmarkRunner):
    benchmark_id = "db2_database"
    benchmark_name = "CIS IBM DB2 - Database & Instance"
    connection_kind = "db2"

    def __init__(self, target: Target, connection: Db2Connection, *, level: int = 2) -> None:
        super().__init__(target, level=level)
        self.connection = connection

    def get_checks(self) -> Sequence[Check]:
        return DB2_DATABASE_CHECKS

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
