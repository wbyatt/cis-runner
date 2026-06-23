# AGENTS.md — shared baseline for AI agents working in this repo

This file is the canonical, agent-facing orientation for the CIS DB2 benchmark
runner. Both agent personas (see [`.claude/agents/`](.claude/agents/)) read this
first. Humans should start with [`README.md`](README.md); this file assumes you
already grasp the high-level purpose and focuses on rules and structure.

## What this project is

A Python tool that assesses a fleet of IBM DB2 databases and their hosts against
the CIS IBM DB2 Benchmark and emits a markdown failure report (always) plus a
dense CSV of every check (on `--full-report`). It is object-oriented and
engine-agnostic: the DB2 host and database benchmarks are the first two
implementations of a general framework that can be extended to other engines
(e.g. PostgreSQL).

## Golden rules (invariants — do not break these)

1. **Single code path.** Every scan runs against real endpoints. There is no
   fixture mode, no demo mode, no dev/prod switch in code. Whether endpoints are
   dev or production is decided entirely by config/environment. Do **not**
   reintroduce in-package fixtures or a `--demo`-style flag. (Tests may use
   `unittest.mock`; that is test-only scaffolding in `tests/`, not shipped code.)
2. **Read-only against targets.** Checks gather evidence only (`stat`, `find`,
   `SELECT`, config reads). A check must never modify a target.
3. **Lazy driver imports.** `paramiko` and `ibm_db` are imported *inside* the
   methods that use them, never at module top level, so the package imports and
   the test suite run without those native libraries installed. Preserve this.
4. **Error isolation.** A single check raising an exception becomes an `ERROR`
   result; a connection/setup failure turns the whole benchmark's catalogue into
   `ERROR` results. One failure never aborts the scan. This is handled centrally
   in `runners/base.py` — don't add broad try/except inside individual checks to
   "be safe"; let the framework catch.
5. **Checks are data, not control flow.** A check is metadata + a small
   `evaluate` callable. Prefer the factory helpers; reach for a custom `evaluate`
   only when a check's logic genuinely doesn't fit a factory.
6. **Every check carries operator value.** id, title, section, rationale,
   remediation, level, severity. Reports are read by security professionals; a
   check with an empty rationale or remediation is incomplete.
7. **Check ids are unique within a catalogue.** Enforced by a test.

## Repository map

```
cis_runner/
├── cli.py            # command-line entry point + orchestration (heavily commented)
├── scan.py           # scan(targets) -> list[CheckResult]; the (target x benchmark) loop
├── config.py         # load_config(): YAML/JSON -> Target[], with ${ENV} expansion
├── models.py         # data model: Target, Check result/outcome, Status, Severity, RunSummary
├── connections/
│   ├── base.py       # HostConnection / Db2Connection ABCs + CommandResult
│   ├── ssh.py        # SSHConnection (paramiko) — host transport
│   ├── db2.py        # IbmDbConnection (ibm_db) — database transport
│   └── factory.py    # build_connection(target, kind): the one place connections are built
├── checks/
│   ├── base.py       # Check dataclass + HostContext / Db2DbContext (what evaluate() receives)
│   ├── helpers.py    # predicates + check factories (the extension toolkit)
│   ├── db2_v11_host_checks.py      # DB2_V11_HOST_CHECKS catalogue (OS/filesystem, over SSH)
│   ├── db2_v11_database_checks.py  # DB2_V11_DATABASE_CHECKS: concatenates the section modules below
│   ├── db2_v11_database_checks_4_2.py  # 4.2 Secure the Database Catalog Views (SYSCAT/SYSSTAT)
│   ├── db2_v11_database_checks_4_3.py  # 4.3 Secure the Database Catalog Tables (SYSIBM)
│   ├── db2_v12_host_checks.py      # DB2_V12_HOST_CHECKS scaffold (v12, not yet populated)
│   └── db2_v12_database_checks.py  # DB2_V12_DATABASE_CHECKS scaffold (v12, not yet populated)
├── runners/
│   ├── base.py       # BenchmarkRunner ABC: level filtering, timing, error isolation
│   ├── db2_host.py   # _Db2HostRunnerBase + Db2V11/Db2V12HostBenchmarkRunner
│   ├── db2_database.py # _Db2DatabaseRunnerBase + Db2V11/Db2V12DatabaseBenchmarkRunner
│   └── __init__.py   # BENCHMARK_RUNNERS registry (benchmark id -> runner class)
└── reporting/
    ├── base.py       # Reporter ABC + grouping/aggregation helpers
    ├── markdown.py   # MarkdownFailureReporter (human report)
    └── csv_report.py # CSVReporter (dense full report)
tests/                # stdlib unittest; drivers mocked at the import boundary
docker/, docker-compose.yml  # real DB2 dev fleet (SSH + Db2 protocol)
config/targets.example.yaml  # the target-list schema, by example
```

### Data flow (one mental model for the whole tool)

```
config file ──load_config──> Target[]
                               │  (scan: for each target × benchmark)
                               ▼
                         build_connection(target, kind)
                               ▼
                    BenchmarkRunner.run()  ── evaluates each Check ──>
                               ▼
                         list[CheckResult]   ◄── the single source of truth
                          /            \
              MarkdownFailureReporter   CSVReporter   ──> files on disk
```

## How to validate your changes

```bash
python3 -m unittest discover -s tests   # full suite (no DB2/SSH/drivers needed)
python3 -m compileall -q cis_runner tests
```

Always run the tests after a change. If you add a check/benchmark/target, add or
update a test for it. Tests must stay runnable without `paramiko`/`ibm_db`
installed — mock them at the boundary as in `tests/test_connections.py`.

## Conventions

- **Python 3.10+.** `from __future__ import annotations` at the top of modules.
- **Dataclasses** for data (`Target`, `Check`, `CheckResult`, `CheckOutcome`).
- **ABCs** define contracts (`BenchmarkRunner`, `HostConnection`, `Db2Connection`,
  `Reporter`); concrete classes implement them.
- **Registries** are the pluggability seam: `BENCHMARK_RUNNERS`
  (`runners/__init__.py`) and `_REPORT_FORMATS` (`cli.py`). Register, don't
  special-case.
- **String enums** for `Status`/`Severity` (cheap to serialise and print).
- **Keyword-only arguments** (after `*`) for optional/named parameters.
- **Leading underscore** = internal helper, not public API.
- Comments and docstrings are written for two readers at once: a security
  professional who is not a programmer, and an agent extending the code. Match
  that style (see `cli.py` for the reference level of narration).

## The two personas

- **`cis-maintainer`** — works on the codebase at large (framework, runners,
  connections, reporting, CLI, refactors). Owns the architecture and the rules
  above.
- **`cis-check-author`** — *only* extends coverage (new checks, benchmarks,
  target/connection types) through the documented seams, additively, without
  altering the engine. See its definition for the precise in-bounds/out-of-bounds
  list and step-by-step extension recipes.

Pick the narrowest persona that fits the task.
