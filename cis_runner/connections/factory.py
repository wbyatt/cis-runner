"""Build the connection a runner needs from a target's configuration.

There is exactly one code path: every connection is a real one (SSH for host
checks, ibm_db for database checks). Which endpoints get scanned -- dev or
production -- is purely a function of the config/environment passed in, never a
mode selected in code.
"""

from __future__ import annotations

from typing import Union

from ..models import Target
from .base import Db2Connection, HostConnection
from .db2 import IbmDbConnection
from .ssh import SSHConnection


def build_connection(target: Target, kind: str) -> Union[HostConnection, Db2Connection]:
    """Return the connection for ``kind`` ("host" or "db2") on ``target``."""
    if kind == "host":
        if target.ssh is None:
            raise ValueError(f"target {target.name!r} has no ssh configuration")
        s = target.ssh
        return SSHConnection(s.host, port=s.port, username=s.username,
                             password=s.password, key_filename=s.key_filename,
                             timeout=s.timeout)
    if kind == "db2":
        if target.db2 is None:
            raise ValueError(f"target {target.name!r} has no db2 configuration")
        d = target.db2
        return IbmDbConnection(d.host, port=d.port, database=d.database,
                               username=d.username, password=d.password,
                               timeout=d.timeout)
    raise ValueError(f"unknown connection kind: {kind!r}")
