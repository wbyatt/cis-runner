"""ibm_db-backed :class:`Db2Connection`.

Configuration and registry are read through the SYSIBMADM administrative views
so everything goes over the single SQL connection (no shelling out):

* ``SYSIBMADM.DBMCFG``        -- database manager config
* ``SYSIBMADM.DBCFG``         -- database config
* ``SYSIBMADM.REG_VARIABLES`` -- registry variables

ibm_db is imported lazily so the package imports without the native client.
"""

from __future__ import annotations

from typing import Any, Optional

from .base import Db2Connection


class IbmDbConnection(Db2Connection):
    def __init__(self, host: str, *, port: int = 50000, database: str,
                 username: str, password: Optional[str], timeout: float = 30.0) -> None:
        self.host = host
        self.port = port
        self.database = database
        self.username = username
        self.password = password
        self.timeout = timeout
        self._conn = None

    def open(self) -> None:
        import ibm_db  # lazy: only needed for live runs

        dsn = (
            f"DATABASE={self.database};"
            f"HOSTNAME={self.host};"
            f"PORT={self.port};"
            f"PROTOCOL=TCPIP;"
            f"UID={self.username};"
            f"PWD={self.password};"
            f"CONNECTTIMEOUT={int(self.timeout)};"
        )
        self._conn = ibm_db.connect(dsn, "", "")

    def close(self) -> None:
        if self._conn is not None:
            import ibm_db

            try:
                ibm_db.close(self._conn)
            finally:
                self._conn = None

    def query(self, sql: str) -> list[dict[str, Any]]:
        import ibm_db

        if self._conn is None:
            raise RuntimeError("IbmDbConnection.query() called before open()")
        stmt = ibm_db.exec_immediate(self._conn, sql)
        rows: list[dict[str, Any]] = []
        row = ibm_db.fetch_assoc(stmt)
        while row:
            rows.append({str(k).upper(): v for k, v in row.items()})
            row = ibm_db.fetch_assoc(stmt)
        return rows

    # -- configuration helpers ------------------------------------------------ #
    def _name_value(self, sql: str, name_col: str, value_col: str) -> dict[str, str]:
        result: dict[str, str] = {}
        for row in self.query(sql):
            name = str(row.get(name_col, "")).strip().upper()
            if not name or name in result:
                continue  # DBCFG/REG can repeat per member; keep the first
            value = row.get(value_col)
            result[name] = "" if value is None else str(value).strip()
        return result

    def get_dbm_cfg(self) -> dict[str, str]:
        return self._name_value(
            "SELECT NAME, VALUE FROM SYSIBMADM.DBMCFG", "NAME", "VALUE")

    def get_db_cfg(self) -> dict[str, str]:
        return self._name_value(
            "SELECT NAME, VALUE FROM SYSIBMADM.DBCFG", "NAME", "VALUE")

    def get_registry(self) -> dict[str, str]:
        return self._name_value(
            "SELECT REG_VAR_NAME, REG_VAR_VALUE FROM SYSIBMADM.REG_VARIABLES",
            "REG_VAR_NAME", "REG_VAR_VALUE")
