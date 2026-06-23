"""Unit tests for predicates, check factories and the catalogues."""

import unittest

from cis_runner.checks.base import Db2DbContext, HostContext
from cis_runner.checks.db2_v11_database_checks import DB2_V11_DATABASE_CHECKS
from cis_runner.checks.db2_v11_host_checks import DB2_V11_HOST_CHECKS
from cis_runner.checks.db2_v12_database_checks import DB2_V12_DATABASE_CHECKS
from cis_runner.checks.db2_v12_host_checks import DB2_V12_HOST_CHECKS
from cis_runner.checks.helpers import (
    eq,
    file_mode_check,
    gte,
    none_of,
    one_of,
    subset_of,
)
from cis_runner.models import Status, Target

from tests.support import (
    HARD_DB,
    HARD_DBM,
    HARD_REG,
    LAX_DB,
    LAX_DBM,
    LAX_REG,
    host_mock,
    lax_grant_rows,
    ok,
)


def _check_by_id(catalogue, check_id):
    return next(c for c in catalogue if c.id == check_id)


class PredicateTests(unittest.TestCase):
    def test_eq_is_case_and_space_insensitive(self):
        self.assertTrue(eq("NO")(" no "))
        self.assertFalse(eq("NO")("yes"))

    def test_gte_handles_non_numeric(self):
        self.assertTrue(gte(3)("3"))
        self.assertTrue(gte(3)("4"))
        self.assertFalse(gte(3)("2"))
        self.assertFalse(gte(3)("auto"))  # unparsable => fail closed

    def test_one_of_and_none_of(self):
        self.assertTrue(one_of(["A", "B"])("a"))
        self.assertFalse(one_of(["A", "B"])("c"))
        self.assertTrue(none_of(["X"])("y"))
        self.assertFalse(none_of(["X"])("x"))

    def test_subset_of_requires_present_and_allowed(self):
        p = subset_of(["TCPIP", "SSL"])
        self.assertTrue(p("TCPIP"))
        self.assertTrue(p("tcpip,ssl"))
        self.assertFalse(p(""))             # empty => fail
        self.assertFalse(p("TCPIP,NPIPE"))  # disallowed token => fail


class FileModeCheckTests(unittest.TestCase):
    def _ctx(self, stat_output, *, exit_code=0):
        conn = host_mock(lambda cmd: ok(stat_output, exit_code=exit_code))
        return HostContext(Target(name="t"), conn, "db2inst1",
                           "/home/db2inst1", "/opt/ibm/db2/V11.5")

    def test_world_writable_fails(self):
        check = file_mode_check("x", "t", "{instance_home}", forbid_bits=0o002,
                                section="s", rationale="r", remediation="m")
        self.assertEqual(check.evaluate(self._ctx("777|db2inst1|db2adm")).status,
                         Status.FAIL)

    def test_clean_mode_passes(self):
        check = file_mode_check("x", "t", "{instance_home}", forbid_bits=0o002,
                                section="s", rationale="r", remediation="m")
        self.assertEqual(check.evaluate(self._ctx("750|db2inst1|db2adm")).status,
                         Status.PASS)

    def test_wrong_owner_fails(self):
        check = file_mode_check("x", "t", "{instance_home}", forbid_bits=0o002,
                                owner_attr="instance_owner",
                                section="s", rationale="r", remediation="m")
        out = check.evaluate(self._ctx("750|root|db2adm"))
        self.assertEqual(out.status, Status.FAIL)
        self.assertIn("owner", out.evidence)

    def test_missing_path_uses_missing_status(self):
        check = file_mode_check("x", "t", "{instance_home}", forbid_bits=0o002,
                                section="s", rationale="r", remediation="m",
                                missing_status=Status.NOT_APPLICABLE)
        self.assertEqual(check.evaluate(self._ctx("", exit_code=1)).status,
                         Status.NOT_APPLICABLE)


class DatabaseCatalogueTests(unittest.TestCase):
    def _ctx(self, *, dbm, db, registry, rows_for=None):
        from unittest import mock
        conn = mock.Mock()
        conn.query.side_effect = rows_for or (lambda sql: [])
        return Db2DbContext(Target(name="t"), conn, dict(dbm), dict(db), dict(registry))

    def test_lax_config_fails_strong_auth(self):
        ctx = self._ctx(dbm=LAX_DBM, db=LAX_DB, registry=LAX_REG)
        self.assertEqual(_check_by_id(DB2_V11_DATABASE_CHECKS, "4.1").evaluate(ctx).status,
                         Status.FAIL)

    def test_hardened_config_passes_strong_auth(self):
        ctx = self._ctx(dbm=HARD_DBM, db=HARD_DB, registry=HARD_REG)
        self.assertEqual(_check_by_id(DB2_V11_DATABASE_CHECKS, "4.1").evaluate(ctx).status,
                         Status.PASS)

    def test_grant_check_fails_when_rows_returned(self):
        ctx = self._ctx(dbm=LAX_DBM, db=LAX_DB, registry=LAX_REG,
                        rows_for=lax_grant_rows)
        self.assertEqual(_check_by_id(DB2_V11_DATABASE_CHECKS, "7.1").evaluate(ctx).status,
                         Status.FAIL)

    def test_grant_check_passes_when_no_rows(self):
        ctx = self._ctx(dbm=HARD_DBM, db=HARD_DB, registry=HARD_REG)
        self.assertEqual(_check_by_id(DB2_V11_DATABASE_CHECKS, "7.1").evaluate(ctx).status,
                         Status.PASS)

    def test_manual_check_reported_manual(self):
        ctx = self._ctx(dbm=HARD_DBM, db=HARD_DB, registry=HARD_REG)
        self.assertEqual(_check_by_id(DB2_V11_DATABASE_CHECKS, "8.1").evaluate(ctx).status,
                         Status.MANUAL)

    def test_whole_hardened_catalogue_passes_or_manual(self):
        ctx = self._ctx(dbm=HARD_DBM, db=HARD_DB, registry=HARD_REG)
        for c in DB2_V11_DATABASE_CHECKS:
            self.assertIn(c.evaluate(ctx).status, (Status.PASS, Status.MANUAL),
                          f"{c.id} unexpectedly failed")


class HostCatalogueTests(unittest.TestCase):
    """Each host check runs exactly one command, so a per-check command response
    is enough to drive it through the real catalogue."""

    def _ctx(self, responder):
        return HostContext(Target(name="t"), host_mock(responder), "db2inst1",
                           "/database/config/db2inst1", "/opt/ibm/db2/V11.5")

    def test_umask_pass_and_fail(self):
        check = _check_by_id(DB2_V11_HOST_CHECKS, "3.7")
        self.assertEqual(check.evaluate(self._ctx(lambda c: ok("0022\n"))).status,
                         Status.PASS)
        self.assertEqual(check.evaluate(self._ctx(lambda c: ok("0000\n"))).status,
                         Status.FAIL)

    def test_sample_database_detection(self):
        check = _check_by_id(DB2_V11_HOST_CHECKS, "6.1")
        present = self._ctx(lambda c: ok("Database alias = SAMPLE\n"))
        absent = self._ctx(lambda c: ok("Database alias = TESTDB\n"))
        self.assertEqual(check.evaluate(present).status, Status.FAIL)
        self.assertEqual(check.evaluate(absent).status, Status.PASS)

    def test_world_writable_find(self):
        check = _check_by_id(DB2_V11_HOST_CHECKS, "3.6")
        dirty = self._ctx(lambda c: ok("/sqllib/a.log\n/sqllib/b.sh\n"))
        clean = self._ctx(lambda c: ok(""))
        self.assertEqual(check.evaluate(dirty).status, Status.FAIL)
        self.assertEqual(check.evaluate(clean).status, Status.PASS)


class CatalogueShapeTests(unittest.TestCase):
    def test_check_ids_are_unique_per_catalogue(self):
        for catalogue in (DB2_V11_HOST_CHECKS, DB2_V11_DATABASE_CHECKS,
                          DB2_V12_HOST_CHECKS, DB2_V12_DATABASE_CHECKS):
            ids = [c.id for c in catalogue]
            self.assertEqual(len(ids), len(set(ids)))

    def test_v12_scaffolds_are_non_empty_and_carry_operator_value(self):
        # Scaffolds must still surface *something* (a MANUAL placeholder) so a v12
        # scan can never be mistaken for a clean pass, and every check must carry
        # rationale + remediation (AGENTS.md invariant 6).
        for catalogue in (DB2_V12_HOST_CHECKS, DB2_V12_DATABASE_CHECKS):
            self.assertTrue(catalogue, "v12 scaffold catalogue is empty")
            for c in catalogue:
                self.assertTrue(c.rationale.strip())
                self.assertTrue(c.remediation.strip())


if __name__ == "__main__":
    unittest.main()
