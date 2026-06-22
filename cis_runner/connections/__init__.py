"""Connection implementations for gathering benchmark evidence."""

from .base import CommandResult, Db2Connection, HostConnection
from .db2 import IbmDbConnection
from .factory import build_connection
from .ssh import SSHConnection

__all__ = [
    "CommandResult",
    "HostConnection",
    "Db2Connection",
    "SSHConnection",
    "IbmDbConnection",
    "build_connection",
]
