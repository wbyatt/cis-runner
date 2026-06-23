"""Check definitions and catalogues.

Catalogues are split by DB2 major version: the ``*_v11_*`` modules hold the
transcribed CIS IBM Db2 11 Benchmark; the ``*_v12_*`` modules are scaffolds for
the (not-yet-published) v12 benchmark. Each (version x surface) pair is its own
catalogue and its own registered benchmark -- see ``runners/__init__.py``.
"""

from .base import Check, Db2DbContext, HostContext
from .db2_v11_database_checks import DB2_V11_DATABASE_CHECKS
from .db2_v11_host_checks import DB2_V11_HOST_CHECKS
from .db2_v12_database_checks import DB2_V12_DATABASE_CHECKS
from .db2_v12_host_checks import DB2_V12_HOST_CHECKS

__all__ = [
    "Check",
    "HostContext",
    "Db2DbContext",
    "DB2_V11_HOST_CHECKS",
    "DB2_V11_DATABASE_CHECKS",
    "DB2_V12_HOST_CHECKS",
    "DB2_V12_DATABASE_CHECKS",
]
