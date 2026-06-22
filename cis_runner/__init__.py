"""cis_runner — an extensible CIS benchmark runner.

The package assesses a fleet of targets against CIS benchmarks. It ships with
DB2 host (OS/filesystem, over SSH) and DB2 database/instance (over the ibm_db
driver) benchmarks, but the architecture is engine-agnostic:

    BenchmarkRunner   -- orchestrates checks for one (target, benchmark)
    Check             -- one CIS recommendation (metadata + evaluate())
    *Connection       -- how evidence is gathered (SSH for host, ibm_db for db)
    build_connection  -- constructs the connection for a target from its config
    Reporter          -- renders results (markdown failure report, dense CSV)

There is a single code path: every scan runs against real endpoints. Which
endpoints (dev or production) is decided entirely by the config/environment.

Add a new technology (e.g. PostgreSQL) by writing a Connection, a check
catalogue and a BenchmarkRunner subclass, then registering it in
``cis_runner.runners.BENCHMARK_RUNNERS``.
"""

from .models import (
    CheckOutcome,
    CheckResult,
    Db2Config,
    RunSummary,
    SSHConfig,
    Severity,
    Status,
    Target,
)
from .scan import scan

__version__ = "0.1.0"

__all__ = [
    "scan",
    "Target",
    "SSHConfig",
    "Db2Config",
    "CheckResult",
    "CheckOutcome",
    "RunSummary",
    "Status",
    "Severity",
    "__version__",
]
