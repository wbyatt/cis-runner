"""Validate the real connection classes by mocking only the external driver.

This exercises the one and only code path (``SSHConnection`` / ``IbmDbConnection``)
with the native libraries stubbed at the import boundary -- no fixture classes.
"""

import sys
import types
import unittest
from unittest import mock

from cis_runner.connections.db2 import IbmDbConnection
from cis_runner.connections.ssh import SSHConnection


def _fake_paramiko(exec_map):
    mod = types.ModuleType("paramiko")

    class FakeChannel:
        def __init__(self, code):
            self._code = code

        def recv_exit_status(self):
            return self._code

    class FakeStream:
        def __init__(self, data="", channel=None):
            self._data = data.encode()
            self.channel = channel

        def read(self):
            return self._data

        def close(self):
            pass

    class FakeClient:
        def set_missing_host_key_policy(self, policy):
            pass

        def connect(self, **kwargs):
            self.kwargs = kwargs

        def exec_command(self, command, timeout=None):
            out, err, code = exec_map(command)
            return (FakeStream(), FakeStream(out, FakeChannel(code)), FakeStream(err))

        def close(self):
            pass

    mod.SSHClient = FakeClient
    mod.AutoAddPolicy = lambda: object()
    return mod


def _fake_ibm_db(rows_by_sql):
    mod = types.ModuleType("ibm_db")

    class Stmt:
        def __init__(self, rows):
            self.it = iter(rows)

    mod.connect = lambda dsn, u, p: {"dsn": dsn}
    mod.exec_immediate = lambda conn, sql: Stmt(rows_by_sql.get(sql, []))

    def fetch_assoc(stmt):
        try:
            return next(stmt.it)
        except StopIteration:
            return False

    mod.fetch_assoc = fetch_assoc
    mod.close = lambda conn: None
    return mod


class SSHConnectionTests(unittest.TestCase):
    def test_run_parses_stdout_and_exit_code(self):
        fake = _fake_paramiko(lambda cmd: ("750|db2inst1|db2adm\n", "", 0))
        with mock.patch.dict(sys.modules, {"paramiko": fake}):
            conn = SSHConnection("h", username="root", password="pw")
            conn.open()
            res = conn.run("stat -c '%a|%U|%G' /x")
            conn.close()
        self.assertTrue(res.ok)
        self.assertEqual(res.out, "750|db2inst1|db2adm")

    def test_nonzero_exit_is_not_ok(self):
        fake = _fake_paramiko(lambda cmd: ("", "no such file", 1))
        with mock.patch.dict(sys.modules, {"paramiko": fake}):
            conn = SSHConnection("h", username="root", password="pw")
            conn.open()
            res = conn.run("stat /missing")
            conn.close()
        self.assertFalse(res.ok)
        self.assertEqual(res.exit_code, 1)


class IbmDbConnectionTests(unittest.TestCase):
    def test_get_dbm_cfg_parses_name_value(self):
        rows = {"SELECT NAME, VALUE FROM SYSIBMADM.DBMCFG":
                [{"NAME": "AUTHENTICATION", "VALUE": "SERVER_ENCRYPT"},
                 {"NAME": "FED_NOAUTH", "VALUE": "NO"}]}
        fake = _fake_ibm_db(rows)
        with mock.patch.dict(sys.modules, {"ibm_db": fake}):
            conn = IbmDbConnection("h", database="D", username="u", password="p")
            conn.open()
            cfg = conn.get_dbm_cfg()
            conn.close()
        self.assertEqual(cfg["AUTHENTICATION"], "SERVER_ENCRYPT")
        self.assertEqual(cfg["FED_NOAUTH"], "NO")

    def test_query_upper_cases_keys(self):
        rows = {"SELECT 1": [{"grantee": "PUBLIC"}]}
        fake = _fake_ibm_db(rows)
        with mock.patch.dict(sys.modules, {"ibm_db": fake}):
            conn = IbmDbConnection("h", database="D", username="u", password="p")
            conn.open()
            out = conn.query("SELECT 1")
            conn.close()
        self.assertEqual(out, [{"GRANTEE": "PUBLIC"}])


if __name__ == "__main__":
    unittest.main()
