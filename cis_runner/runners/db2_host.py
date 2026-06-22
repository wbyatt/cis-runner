"""DB2 host / operating-system benchmark runner."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator, Sequence

from ..checks.base import Check, HostContext
from ..checks.db2_host_checks import DB2_HOST_CHECKS
from ..connections.base import HostConnection
from ..models import Target
from .base import BenchmarkRunner


class Db2HostBenchmarkRunner(BenchmarkRunner):
    benchmark_id = "db2_host"
    benchmark_name = "CIS IBM DB2 - Host & Filesystem"
    connection_kind = "host"

    def __init__(self, target: Target, connection: HostConnection, *, level: int = 2) -> None:
        super().__init__(target, level=level)
        self.connection = connection

    def get_checks(self) -> Sequence[Check]:
        return DB2_HOST_CHECKS

    @contextmanager
    def build_context(self) -> Iterator[HostContext]:
        self.connection.open()
        try:
            ctx = HostContext(
                target=self.target,
                connection=self.connection,
                instance_owner=self.target.instance_owner,
                instance_home=self.target.instance_home,
                install_path=self.target.install_path,
            )
            yield ctx
        finally:
            self.connection.close()
