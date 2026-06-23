# CIS DB2 Benchmark Runner

An object-oriented, extensible runner that assesses a fleet of **IBM DB2**
databases and their **hosts** against the
[CIS IBM DB2 Benchmark](https://www.cisecurity.org/benchmark/ibm_db2), and emits:

* a **Markdown failure report** (what's broken + how to fix it), always; and
* a **dense CSV report** of *every* check and its result, with `--full-report`.

Benchmarks are split by DB2 major version. The **v11** catalogues are populated
from the CIS IBM Db2 11 Benchmark; the **v12** catalogues are scaffolds awaiting
that benchmark's publication (each currently reports a single `MANUAL`
"not yet implemented" result so a v12 scan can't be mistaken for a clean pass):

| Benchmark id        | What it checks                                   | Transport       | Status   |
|---------------------|--------------------------------------------------|-----------------|----------|
| `db2_v11_host`      | OS / filesystem hardening (permissions, umask, …) | SSH (paramiko)  | populated |
| `db2_v11_database`  | Instance & database config, registry, privileges  | `ibm_db` driver | populated |
| `db2_v12_host`      | v12 OS / filesystem hardening                     | SSH (paramiko)  | scaffold |
| `db2_v12_database`  | v12 instance & database config                    | `ibm_db` driver | scaffold |

The architecture is engine-agnostic: adding, say, a CIS PostgreSQL benchmark — or
filling in the v12 catalogues — is a matter of writing/registering one runner +
check catalogue (see [Extending](#extending-the-runner)).

---

There is a **single code path**: every scan runs against real endpoints over
SSH and the Db2 protocol. Whether those endpoints are dev or production is
decided entirely by the config/environment you point it at — never by a mode in
the code.

Run the test suite (standard library only — the drivers are mocked at the import
boundary, so no DB2/SSH or native libraries are needed):

```bash
make test          # or: python3 -m unittest discover -s tests
```

---

## Running a scan

### 1. Install dependencies

```bash
make install       # paramiko, ibm-db, PyYAML
```

`ibm-db` bundles the IBM CLI driver, so no separate client install is needed.

### 2. Bring up the dev fleet (real DB2 in Docker)

Two real IBM Db2 (community) containers, each reachable over **SSH** (host
checks) and the **Db2 protocol** (database checks) — mirroring production, where
hosts are reached by SSH.

```bash
make up            # docker compose up -d --build
make wait          # block until both endpoints are healthy (first boot ~minutes)
```

> ⚠️ Real Db2 containers are heavy: privileged, several GB RAM each, and a few
> minutes to initialise. On a constrained machine bring them up one at a time:
> `docker compose up -d db2-a`.

| Service  | Container  | Db2 port | SSH port | Posture                       |
|----------|------------|----------|----------|-------------------------------|
| `db2-a`  | `db2cis-a` | `50000`  | `2221`   | lax (defaults + SAMPLE db)    |
| `db2-b`  | `db2cis-b` | `50001`  | `2222`   | hardened (CIS-aligned config) |

SSH is added to the official image via a `/var/custom` hook
([`docker/db2-custom.sh`](docker/db2-custom.sh)) — the documented Db2 extension
point — so the base entrypoint that initialises the instance is left untouched.
The same hook optionally hardens `db2-b`, so the two reports differ meaningfully.

### 3. Configure targets

```bash
cp config/targets.example.yaml config/targets.yaml
export DB2CIS_SSH_PASSWORD=db2cis-dev
export DB2CIS_DB_PASSWORD=db2cis-dev
```

The example config already matches the compose fleet. Passwords use
`${ENV_VAR}` references so the file stays free of secrets.

### 4. Scan

```bash
python3 -m cis_runner -c config/targets.yaml --full-report -o reports
# CI gate: non-zero exit if anything fails or errors
python3 -m cis_runner -c config/targets.yaml --fail-on-findings
```

---

## CLI reference

```
python -m cis_runner [options]

  -c, --config PATH       targets config (YAML or JSON) [required]
  -o, --output-dir DIR    where reports are written (default: reports)
      --level {1,2}       CIS profile level to run (default: from config, else 2)
      --benchmarks LIST   comma-separated subset, e.g. db2_v11_host,db2_v11_database
      --full-report       also write the dense CSV report
      --report-format csv format for the dense report (default: csv)
      --fail-on-findings  exit 1 if any check FAILs or ERRORs (for CI)
  -v, --verbose / -q, --quiet
```

Outputs:

* `cis-failure-report.md` — summary table + every FAIL/ERROR with rationale,
  evidence and remediation, plus a list of MANUAL items. Passing checks are
  counted, not listed.
* `cis-full-report.csv` — one row per check (all statuses), one line each:
  `target, benchmark, check_id, title, section, level, severity, status,
  expected, actual, evidence, remediation, duration_ms, …`.

---

## Architecture

```
                 ┌──────────────┐   reads
  targets.yaml ─►│   config     │
                 └──────┬───────┘
                        │  Target[]
                        ▼                for each (target, benchmark)
                 ┌──────────────┐        ┌──────────────────────────┐
                 │    scan()    ├───────►│ build_connection(target) │
                 └──────┬───────┘        │  → SSHConnection (host)  │
                        │  CheckResult[] │  → IbmDbConnection (db2) │
       ┌────────────────┼─────────┐      └────────────┬─────────────┘
       ▼                ▼         ▼                   │ used by
  Markdown report   CSV report   BenchmarkRunner ─────┘
                                 ├─ Db2V11HostBenchmarkRunner      → DB2_V11_HOST_CHECKS
                                 ├─ Db2V11DatabaseBenchmarkRunner  → DB2_V11_DATABASE_CHECKS
                                 ├─ Db2V12HostBenchmarkRunner      → DB2_V12_HOST_CHECKS   (scaffold)
                                 └─ Db2V12DatabaseBenchmarkRunner  → DB2_V12_DATABASE_CHECKS (scaffold)
```

Key types (all in `cis_runner/`):

* **`BenchmarkRunner`** (`runners/base.py`) — the abstract base. Owns profile-
  level filtering, connection lifecycle, per-check timing, and turning
  exceptions into `ERROR` results (one broken check never aborts a run, and a
  connection failure errors that benchmark's whole catalogue). Subclasses supply
  `get_checks()` and `build_context()`.
* **`Check`** (`checks/base.py`) — one CIS recommendation: metadata
  (id, title, section, level, severity, rationale, remediation) + an `evaluate`
  callable. Most checks are declared with the factories in `checks/helpers.py`
  (`dbm_cfg_check`, `file_mode_check`, `sql_no_rows_check`, …).
* **`HostConnection` / `Db2Connection`** (`connections/`) — how evidence is
  gathered: `SSHConnection` (paramiko) and `IbmDbConnection` (ibm_db). Both
  import their native driver lazily, so the package imports without them.
* **`build_connection`** (`connections/factory.py`) — constructs the right
  connection for a target+kind from config. The one place connections are built.
* **`Reporter`** (`reporting/`) — `MarkdownFailureReporter`, `CSVReporter`.

```
cis_runner/
├── cli.py            # argument parsing + orchestration
├── scan.py           # run benchmarks across targets -> CheckResult[]
├── config.py         # YAML/JSON loader with ${ENV} expansion
├── models.py         # Target, Check result/outcome, Status, RunSummary
├── connections/      # base, ssh, db2 (ibm_db), factory (build_connection)
├── checks/           # base + helpers + db2 host & database catalogues
├── runners/          # BenchmarkRunner ABC + db2 host/database runners + registry
└── reporting/        # base + markdown + csv
```

---

## Extending the runner

To add a new technology (e.g. **PostgreSQL**):

1. **Connection** — implement `Db2Connection`-style access, e.g. a
   `PostgresConnection(Db2Connection-equivalent)` exposing the helpers a
   PostgreSQL check catalogue needs.
2. **Checks** — write a `POSTGRES_CHECKS: list[Check]` catalogue using the
   existing helpers (or custom `evaluate` functions).
3. **Runner** — subclass `BenchmarkRunner`, set `benchmark_id` /
   `connection_kind`, and implement `get_checks()` + `build_context()`.
4. **Register** — add it to `BENCHMARK_RUNNERS` in `cis_runner/runners/__init__.py`
   and teach `build_connection` (`connections/factory.py`) how to construct its
   connection from a target.

The CLI, config, scan loop, profile-level filtering, error handling and both
reporters then work unchanged. Adding a CIS recommendation to an existing
benchmark is just one more `Check` appended to its catalogue.

To add an output format, implement a `Reporter` subclass and register it in
`cli._REPORT_FORMATS`.

---

## How checks map to CIS

`db2_v11_database` reads configuration through the administrative views
(`SYSIBMADM.DBMCFG`, `SYSIBMADM.DBCFG`, `SYSIBMADM.REG_VARIABLES`) and privilege
grants from the catalog (`SYSCAT.DBAUTH`, `SYSCAT.TABAUTH`) — all over the single
`ibm_db` connection. `db2_v11_host` runs `stat`/`find`/`umask`/`db2 list database
directory` over SSH against the DB2 host. The shipped v11 catalogues are a
representative subset (authentication, discovery, diagnostics, audit, registry,
privilege grants, catalog-view access, file permissions, SAMPLE removal); extend
them by appending `Check`s. The `db2_v12_*` catalogues mirror this structure but
are not yet populated. Manual recommendations are reported as `MANUAL` and never
auto-passed.

---

## Security notes

* The dev containers enable **password SSH for root** and ship known
  passwords — this is intentional for a throwaway lab and is exactly the kind of
  thing a real scan would flag. Never use these images or `db2cis-dev`
  credentials outside development.
* Keep real `config/targets.yaml` out of version control (it's git-ignored) and
  prefer `${ENV_VAR}` password references or SSH keys.
* Run the scanner from a host that is authorised to access the targets; the
  benchmark only *reads* state and never modifies the targets.
