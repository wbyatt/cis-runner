"""Tests for the markdown and CSV reporters and config loading."""

import csv
import io
import tempfile
import unittest
from pathlib import Path

from cis_runner.config import ConfigError, load_config
from cis_runner.models import Target
from cis_runner.reporting import CSVReporter, MarkdownFailureReporter, group_results
from cis_runner.runners import Db2V11DatabaseBenchmarkRunner

from tests.support import hard_db2_mock, lax_db2_mock


def _results(connection):
    return Db2V11DatabaseBenchmarkRunner(Target(name="db2-x"), connection, level=2).run()


class ReportingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lax = _results(lax_db2_mock())
        cls.hard = _results(hard_db2_mock())

    def test_grouping(self):
        groups = group_results(self.lax + self.hard)
        # 2 distinct targets share one name here (db2-x), so group by benchmark.
        self.assertEqual(len(groups), 1)

    def test_markdown_lists_failures_not_passes(self):
        md = MarkdownFailureReporter(generated_at="t", level=2).render(self.lax)
        self.assertIn("# CIS DB2 Benchmark", md)
        self.assertIn("## Summary", md)
        self.assertIn("[FAIL] 4.1", md)             # known lax failure
        self.assertIn("Manual review required", md)
        self.assertNotIn("[PASS]", md)

    def test_markdown_clean_run_has_no_findings_banner(self):
        md = MarkdownFailureReporter(level=2).render(self.hard)
        self.assertIn("No failures or errors", md)

    def test_csv_row_per_result(self):
        out = CSVReporter().render(self.lax)
        rows = list(csv.DictReader(io.StringIO(out)))
        self.assertEqual(len(rows), len(self.lax))
        for r in rows:                              # dense format: single line each
            for v in r.values():
                self.assertNotIn("\n", v)

    def test_csv_has_expected_columns(self):
        header = CSVReporter().render(self.lax).splitlines()[0].split(",")
        for col in ("target", "check_id", "status", "evidence", "remediation"):
            self.assertIn(col, header)


class ConfigTests(unittest.TestCase):
    def _write(self, name, text):
        p = Path(tempfile.mkdtemp()) / name
        p.write_text(text, encoding="utf-8")
        return p

    def test_load_yaml(self):
        p = self._write("targets.yaml", """
defaults:
  level: 1
  benchmarks: [db2_v11_host]
targets:
  - name: db2-a
    instance_home: /database/config/db2inst1
    ssh: {host: 127.0.0.1, port: 2221, username: root, password: pw}
    db2: {host: 127.0.0.1, port: 50000, database: TESTDB, username: db2inst1, password: pw}
""")
        cfg = load_config(p)
        self.assertEqual(cfg.level, 1)
        self.assertEqual(cfg.benchmarks, ["db2_v11_host"])
        self.assertEqual(cfg.targets[0].ssh.port, 2221)
        self.assertEqual(cfg.targets[0].db2.database, "TESTDB")

    def test_load_json(self):
        p = self._write("targets.json",
                        '{"targets":[{"name":"a","db2":{"host":"h","database":"D",'
                        '"username":"u","password":"p"}}]}')
        self.assertEqual(load_config(p).targets[0].db2.host, "h")

    def test_env_expansion(self):
        import os
        os.environ["DB2_TEST_PW"] = "s3cret"
        p = self._write("t.yaml", """
targets:
  - name: a
    db2: {host: h, database: D, username: u, password: "${DB2_TEST_PW}"}
""")
        self.assertEqual(load_config(p).targets[0].db2.password, "s3cret")

    def test_missing_env_var_raises(self):
        p = self._write("t.yaml", """
targets:
  - name: a
    db2: {host: h, database: D, username: u, password: "${DB2_DEFINITELY_UNSET}"}
""")
        with self.assertRaises(ConfigError):
            load_config(p)

    def test_missing_required_field_raises(self):
        p = self._write("t.yaml", "targets:\n  - name: a\n    db2: {host: h}\n")
        with self.assertRaises(ConfigError):
            load_config(p)

    def test_duplicate_names_raise(self):
        p = self._write("t.yaml", "targets:\n  - {name: a}\n  - {name: a}\n")
        with self.assertRaises(ConfigError):
            load_config(p)


if __name__ == "__main__":
    unittest.main()
