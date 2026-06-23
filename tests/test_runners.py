"""Tests for the runner base class behaviour and the scan orchestrator."""

import unittest
from contextlib import contextmanager
from unittest import mock

from cis_runner.checks.base import Check
from cis_runner.models import CheckOutcome, Severity, Status, Target
from cis_runner.runners import BENCHMARK_RUNNERS, Db2V11DatabaseBenchmarkRunner
from cis_runner.runners.base import BenchmarkRunner
from cis_runner.scan import resolve_benchmarks, scan

from tests.support import hard_db2_mock, lax_db2_mock, host_mock, ok


def _check(check_id, *, level=1, evaluate=None):
    return Check(id=check_id, title=f"check {check_id}", section="s",
                 rationale="r", remediation="m", level=level,
                 severity=Severity.LOW,
                 evaluate=evaluate or (lambda ctx: CheckOutcome.passed()))


class _ListRunner(BenchmarkRunner):
    """Minimal runner over an in-memory check list and a trivial context."""

    benchmark_id = "test"
    benchmark_name = "Test"
    connection_kind = "host"

    def __init__(self, target, checks, *, level=2, raise_on_context=False):
        super().__init__(target, level=level)
        self._checks = checks
        self._raise_on_context = raise_on_context

    def get_checks(self):
        return self._checks

    @contextmanager
    def build_context(self):
        if self._raise_on_context:
            raise ConnectionError("boom")
        yield object()


class RunnerMechanicsTests(unittest.TestCase):
    def setUp(self):
        self.target = Target(name="t")

    def test_level_filtering(self):
        checks = [_check("1", level=1), _check("2", level=2)]
        runner = _ListRunner(self.target, checks, level=1)
        self.assertEqual([c.id for c in runner.selected_checks()], ["1"])

    def test_exception_in_check_becomes_error_result(self):
        def boom(ctx):
            raise RuntimeError("kaboom")

        results = _ListRunner(self.target, [_check("1", evaluate=boom)]).run()
        self.assertEqual(results[0].status, Status.ERROR)
        self.assertIn("kaboom", results[0].error)

    def test_connection_failure_errors_whole_catalogue(self):
        checks = [_check("1"), _check("2")]
        results = _ListRunner(self.target, checks, raise_on_context=True).run()
        self.assertEqual(len(results), 2)
        self.assertTrue(all(r.status == Status.ERROR for r in results))
        self.assertIn("connection error", results[0].error)

    def test_result_carries_metadata(self):
        r = _ListRunner(self.target, [_check("9.9")]).run()[0]
        self.assertEqual(r.check_id, "9.9")
        self.assertEqual(r.target, "t")
        self.assertEqual(r.benchmark_id, "test")
        self.assertGreaterEqual(r.duration_ms, 0.0)


class Db2RunnerIntegrationTests(unittest.TestCase):
    """Drive the real DB2 runners with a mocked connection (single code path)."""

    def test_database_runner_lax_has_failures(self):
        runner = Db2V11DatabaseBenchmarkRunner(Target(name="t"), lax_db2_mock(), level=2)
        results = runner.run()
        statuses = {r.status for r in results}
        self.assertIn(Status.FAIL, statuses)
        self.assertNotIn(Status.ERROR, statuses)
        self.assertEqual(len(results), len(runner.selected_checks()))

    def test_database_runner_hardened_clean(self):
        runner = Db2V11DatabaseBenchmarkRunner(Target(name="t"), hard_db2_mock(), level=2)
        for r in runner.run():
            self.assertIn(r.status, (Status.PASS, Status.MANUAL), f"{r.check_id}")

    def test_runner_opens_and_closes_connection(self):
        conn = hard_db2_mock()
        Db2V11DatabaseBenchmarkRunner(Target(name="t"), conn, level=2).run()
        conn.open.assert_called_once()
        conn.close.assert_called_once()


class ScanTests(unittest.TestCase):
    def _target(self, **kw):
        return Target(name="t", **kw)

    def _patched_connection(self, kind):
        if kind == "db2":
            return lax_db2_mock()
        return host_mock(lambda c: ok("750|db2inst1|db2adm\n"))

    def test_scan_runs_both_benchmarks(self):
        with mock.patch("cis_runner.connections.factory.build_connection",
                        side_effect=lambda t, kind: self._patched_connection(kind)):
            results = scan([self._target()],
                           benchmarks=["db2_v11_host", "db2_v11_database"], level=2)
        benchmarks = {r.benchmark_id for r in results}
        self.assertEqual(benchmarks, {"db2_v11_host", "db2_v11_database"})

    def test_scan_level_one_excludes_level_two(self):
        # db2_v11_host carries both Level 1 and Level 2 checks, so the level-1
        # selection is strictly smaller. (The v11 database catalogue currently has
        # only Level 1 checks, so it would not exercise the exclusion.)
        with mock.patch("cis_runner.connections.factory.build_connection",
                        side_effect=lambda t, kind: self._patched_connection(kind)):
            l1 = scan([self._target()], benchmarks=["db2_v11_host"], level=1)
            l2 = scan([self._target()], benchmarks=["db2_v11_host"], level=2)
        self.assertLess(len(l1), len(l2))

    def test_resolve_benchmarks_rejects_unknown(self):
        with self.assertRaises(ValueError):
            resolve_benchmarks(self._target(benchmarks=["nope"]), ["db2_v11_host"])

    def test_registry_has_versioned_db2_benchmarks(self):
        for benchmark_id in ("db2_v11_host", "db2_v11_database",
                             "db2_v12_host", "db2_v12_database"):
            self.assertIn(benchmark_id, BENCHMARK_RUNNERS)
        self.assertIs(BENCHMARK_RUNNERS["db2_v11_database"],
                      Db2V11DatabaseBenchmarkRunner)


if __name__ == "__main__":
    unittest.main()
