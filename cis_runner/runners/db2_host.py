"""DB2 host / operating-system benchmark runners (v11 and v12).

Both versions share the same SSH transport and the same host-context build; they
differ only in which catalogue they evaluate and their identity. The shared
behaviour lives in :class:`_Db2HostRunnerBase`; each version is a thin subclass.
"""

from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator, Sequence

from ..checks.base import Check, HostContext
from ..checks.db2_v11_host_checks import DB2_V11_HOST_CHECKS
from ..checks.db2_v12_host_checks import DB2_V12_HOST_CHECKS
from ..connections.base import HostConnection
from ..models import Target
from .base import BenchmarkRunner


class _Db2HostRunnerBase(BenchmarkRunner):
    """Shared host-benchmark behaviour. Version subclasses set ``benchmark_id``,
    ``benchmark_name`` and ``checks``; the SSH context build is identical."""

    connection_kind = "host"
    checks: Sequence[Check] = ()

    def __init__(self, target: Target, connection: HostConnection, *, level: int = 2) -> None:
        super().__init__(target, level=level)
        self.connection = connection

    def get_checks(self) -> Sequence[Check]:
        return self.checks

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


class Db2V11HostBenchmarkRunner(_Db2HostRunnerBase):
    benchmark_id = "db2_v11_host"
    benchmark_name = "CIS IBM DB2 v11 - Host & Filesystem"
    checks = DB2_V11_HOST_CHECKS


class Db2V12HostBenchmarkRunner(_Db2HostRunnerBase):
    benchmark_id = "db2_v12_host"
    benchmark_name = "CIS IBM DB2 v12 - Host & Filesystem"
    checks = DB2_V12_HOST_CHECKS
