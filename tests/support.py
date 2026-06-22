"""Test-only scaffolding.

These are standard ``unittest.mock`` doubles used to drive the *real* runner and
check code without a live DB2/SSH endpoint. They are not part of the shipped
package and introduce no alternate application code path.
"""

from __future__ import annotations

from unittest import mock

from cis_runner.connections.base import CommandResult, Db2Connection, HostConnection

# Representative DB2 configuration in two postures.
LAX_DBM = {
    "AUTHENTICATION": "SERVER", "SRVCON_AUTH": "NOT_SPECIFIED", "FED_NOAUTH": "YES",
    "CATALOG_NOAUTH": "YES", "TRUST_ALLCLNTS": "YES", "TRUST_CLNTAUTH": "CLIENT",
    "DISCOVER": "SEARCH", "DISCOVER_INST": "ENABLE", "DIAGLEVEL": "3",
    "KEEPFENCED": "YES",
}
LAX_DB = {"AUDIT_BUF_SZ": "0"}
LAX_REG = {"DB2COMM": ""}

HARD_DBM = {
    "AUTHENTICATION": "SERVER_ENCRYPT", "SRVCON_AUTH": "SERVER_ENCRYPT",
    "FED_NOAUTH": "NO", "CATALOG_NOAUTH": "NO", "TRUST_ALLCLNTS": "NO",
    "TRUST_CLNTAUTH": "SERVER", "DISCOVER": "DISABLE", "DISCOVER_INST": "DISABLE",
    "DIAGLEVEL": "3", "KEEPFENCED": "NO",
}
HARD_DB = {"AUDIT_BUF_SZ": "1024"}
HARD_REG = {"DB2COMM": "TCPIP"}


def lax_grant_rows(sql: str):
    """Privilege-grant query results for a lax target (each row is a violation)."""
    s = sql.upper()
    if "DBADMAUTH = 'Y'" in s:
        return [{"GRANTEE": "PUBLIC"}]
    if "CREATETABAUTH = 'Y'" in s:
        return [{"GRANTEE": "PUBLIC"}]
    if "SYSCAT.TABAUTH" in s:
        return [{"TABSCHEMA": "SYSCAT", "TABNAME": "DBAUTH", "CONTROLAUTH": "Y",
                 "INSERTAUTH": "N", "UPDATEAUTH": "N", "DELETEAUTH": "N"}]
    return []


def db2_mock(*, dbm, db, registry, rows_for=None) -> Db2Connection:
    m = mock.Mock(spec=Db2Connection)
    m.get_dbm_cfg.return_value = dict(dbm)
    m.get_db_cfg.return_value = dict(db)
    m.get_registry.return_value = dict(registry)
    m.query.side_effect = rows_for or (lambda sql: [])
    return m


def lax_db2_mock() -> Db2Connection:
    return db2_mock(dbm=LAX_DBM, db=LAX_DB, registry=LAX_REG, rows_for=lax_grant_rows)


def hard_db2_mock() -> Db2Connection:
    return db2_mock(dbm=HARD_DBM, db=HARD_DB, registry=HARD_REG)


def host_mock(responder) -> HostConnection:
    """``responder`` maps a command string to a :class:`CommandResult`."""
    m = mock.Mock(spec=HostConnection)
    m.run.side_effect = lambda command, **kw: responder(command)
    return m


def ok(stdout: str = "", *, exit_code: int = 0, stderr: str = "") -> CommandResult:
    return CommandResult("cmd", exit_code, stdout, stderr)
