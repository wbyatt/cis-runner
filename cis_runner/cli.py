"""Command-line interface -- the front door of the tool.

WHAT THIS FILE IS
-----------------
This is the program an operator actually runs. Everything a person types on the
command line ("scan these databases, write the report here") is received here,
turned into work, and turned back into report files and an exit status. If you
think of the whole tool as an assembly line, this file is the control panel: it
doesn't perform the security checks itself -- it decides *what* to scan, asks the
rest of the package to do it, and writes out the results.

HOW TO RUN IT
-------------
    # Standard scan: read the target list, write a markdown report into ./reports
    python -m cis_runner -c config/targets.yaml

    # Also produce the dense, every-check spreadsheet (CSV), into ./out
    python -m cis_runner -c config/targets.yaml --full-report -o out

    # "Did anything fail?" gate for automation/CI: the program exits non-zero
    # (a failure status the surrounding pipeline can detect) if any check failed.
    python -m cis_runner -c config/targets.yaml --fail-on-findings

THE PIPELINE AT A GLANCE
------------------------
Data flows through three stages, and `main()` below is organised into exactly
those three labelled stanzas:

    1. SETUP     command-line text + config file  ->  targets, benchmarks, level
    2. SCAN      those inputs                      ->  results (a list of CheckResult)
    3. REPORTING that one list of results          ->  files on disk + an exit code

The single most important data structure is the list produced by stage 2: a flat
`list[CheckResult]`, one entry per (target x benchmark x check). Both reports are
just two different renderings of that same list.

FOR SOMEONE EXTENDING THIS CODE
-------------------------------
You rarely need to touch this file to add a new *benchmark* or *target type* --
those plug in via the registries elsewhere (`cis_runner.runners.BENCHMARK_RUNNERS`
and `cis_runner.connections.factory`). You touch this file when you want to add a
new *command-line option* (edit `build_parser`) or a new *output format* (add to
`_REPORT_FORMATS`).
"""

# `from __future__ import annotations` is a Python compatibility line. It lets us
# write modern type hints (the ": str" / "-> int" annotations below) on older
# interpreters. It has no effect on what the program does -- safe to ignore when
# reading for behaviour.
from __future__ import annotations

# Standard-library building blocks (all ship with Python; nothing to install):
import argparse          # parses the command-line options the operator typed
import logging           # prints progress/status messages to the terminal
import sys               # used to hand our exit code back to the operating system
from datetime import datetime, timezone  # to stamp each report with a UTC time
from pathlib import Path                  # safe, OS-independent file path handling
from typing import Optional, Sequence     # type hints only; no runtime behaviour

# Pieces of THIS tool that the CLI orchestrates. Importing them here is what wires
# the control panel to the machinery:
from .config import ConfigError, load_config         # reads/validates targets.yaml
from .models import CheckResult, RunSummary          # the result + tally datatypes
from .reporting import CSVReporter, MarkdownFailureReporter  # the report writers
from .runners import BENCHMARK_RUNNERS               # registry of available benchmarks
from .scan import scan                               # runs the benchmarks -> results

# A single named logger for the whole tool. Status lines printed during a run
# ("Wrote failure report: ...") go through this. The name "cis_runner" appears in
# the output so it's clear which component spoke.
log = logging.getLogger("cis_runner")

# Registry of dense ("full") report formats, keyed by the name the operator passes
# to --report-format. Today only CSV exists. To add another machine-readable
# format (say JSON), implement a Reporter subclass and add it here, e.g.
# {"csv": CSVReporter, "json": JSONReporter}; the --report-format choices update
# automatically because they are read from this dict.
_REPORT_FORMATS = {"csv": CSVReporter}


def build_parser() -> argparse.ArgumentParser:
    """Define every command-line option the tool accepts.

    This function builds the "parser": the component that reads the words typed
    after `python -m cis_runner` and turns them into structured settings. Each
    `add_argument` call below declares one option, its default, and the one-line
    help text shown by `--help`. Nothing is executed here -- this only *describes*
    the accepted options. To add a new flag, add another `add_argument` call and
    then read `args.<your_flag>` inside `main()`.
    """
    p = argparse.ArgumentParser(
        prog="cis_runner",
        description="Run CIS DB2 benchmarks (host + database) against a fleet of "
                    "DB2 targets and emit a markdown failure report.")

    # --config is REQUIRED: it points at the YAML/JSON file listing the databases
    # and hosts to scan plus how to log into each. With no config there is nothing
    # to do, so the program refuses to start without it.
    p.add_argument("-c", "--config", required=True,
                   help="path to targets config (YAML or JSON)")

    # Where report files are written. Defaults to a ./reports folder, created if
    # it does not already exist.
    p.add_argument("-o", "--output-dir", default="reports",
                   help="directory for report output (default: reports)")

    # CIS benchmarks are graded into Level 1 (baseline) and Level 2 (stricter).
    # Choosing 1 runs only Level 1 checks; choosing 2 runs both. If omitted, the
    # level set in the config file is used.
    p.add_argument("--level", type=int, choices=(1, 2),
                   help="CIS profile level to run (overrides config default)")

    # Limit the run to specific benchmarks (e.g. just the host checks). Given as a
    # comma-separated list; the valid names are pulled live from the benchmark
    # registry so this help text always matches what's actually installed.
    p.add_argument("--benchmarks",
                   help="comma-separated benchmarks to run "
                        f"(choices: {', '.join(BENCHMARK_RUNNERS)})")

    # By default only the human-facing markdown FAILURE report is written. This
    # switch additionally writes the dense report containing EVERY check and its
    # result (pass included) -- useful for spreadsheets, evidence, and diffing
    # one scan against the next. "store_true" means it's an on/off flag: present
    # = on, absent = off.
    p.add_argument("--full-report", action="store_true",
                   help="also emit the dense full report of every check")

    # Which dense format to use when --full-report is on. Choices come straight
    # from the _REPORT_FORMATS registry above.
    p.add_argument("--report-format", default="csv", choices=sorted(_REPORT_FORMATS),
                   help="format for the dense full report (default: csv)")

    # The automation/CI gate. Normally the tool exits "success" as long as it ran,
    # even if checks failed (failures are the expected output of a scan). With
    # this flag on, the presence of any FAIL/ERROR makes the program exit with a
    # failure status, so a pipeline can automatically block on findings.
    p.add_argument("--fail-on-findings", action="store_true",
                   help="exit non-zero if any check FAILs or ERRORs")

    # Two opposite verbosity dials for the status messages on screen.
    p.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    p.add_argument("-q", "--quiet", action="store_true", help="warnings and errors only")
    return p


def _setup_logging(verbose: bool, quiet: bool) -> None:
    """Decide how chatty the on-screen status messages are.

    "Logging level" is just a volume knob. INFO (the default) shows normal
    progress. --verbose turns it up to DEBUG (lots of detail, for diagnosing
    problems). --quiet turns it down to WARNING (near-silence unless something is
    wrong). The leading underscore in the name is a Python convention meaning
    "internal helper, not part of the public interface."
    """
    level = logging.INFO
    if verbose:
        level = logging.DEBUG
    elif quiet:
        level = logging.WARNING
    # Apply the chosen level and a simple line format: "LEVEL name: message".
    logging.basicConfig(level=level, format="%(levelname)s %(name)s: %(message)s")


def _load_inputs(args: argparse.Namespace):
    """Turn the operator's choices into the three things a scan needs.

    `args` is the bundle of parsed command-line options. This reads the config
    file named on the command line and resolves the run-wide settings, returning
    three values together (a "tuple"):

        targets    -- the list of systems to assess (each carries its address and
                      login details); shape: list[Target]
        benchmarks -- which benchmark suites to run by default; shape: list[str],
                      e.g. ["db2_v11_host", "db2_v11_database"]
        level      -- the CIS profile level, 1 or 2

    Note the precedence rule for `level`: a value given on the command line wins;
    otherwise the value from the config file is used. (`args.level or cfg.level`
    reads as "args.level unless it's empty, in which case cfg.level".)
    """
    cfg = load_config(args.config)
    benchmarks = cfg.benchmarks
    level = args.level or cfg.level
    return cfg.targets, benchmarks, level


def _benchmarks_override(args: argparse.Namespace, default: Sequence[str]) -> list[str]:
    """Apply the optional --benchmarks command-line filter.

    If the operator did NOT pass --benchmarks, the run-wide default (from the
    config) is used unchanged. If they DID, the comma-separated text is split into
    a clean list of names, and every name is checked against the registry of
    benchmarks that actually exist. A typo or unknown name raises a ConfigError
    (caught back in `main`, which reports it and stops) rather than silently
    scanning nothing.

    Operator note: this affects the run-wide default only. A target that pins its
    own `benchmarks:` in the config keeps its own list regardless of this flag.
    """
    if not args.benchmarks:
        return list(default)
    # "a, b ,c".split(",") -> ["a", " b ", "c"]; we strip blanks and drop empties.
    chosen = [b.strip() for b in args.benchmarks.split(",") if b.strip()]
    unknown = [b for b in chosen if b not in BENCHMARK_RUNNERS]
    if unknown:
        raise ConfigError(f"unknown benchmark(s): {unknown}; "
                          f"choices: {sorted(BENCHMARK_RUNNERS)}")
    return chosen


def _print_summary(results: list[CheckResult]) -> RunSummary:
    """Tally the results and print a one-glance scoreboard to the terminal.

    Takes the full list of individual check results and counts how many passed,
    failed, errored, etc., then logs that tally. It also returns the tally object
    so the caller can make decisions from it (e.g. the --fail-on-findings gate).
    "score" is the percentage of automatically-scored checks that passed; it is
    "n/a" when nothing was scorable (for example, every check errored out).
    """
    summary = RunSummary.from_results(results)
    score = "n/a" if summary.score_pct is None else f"{summary.score_pct:.1f}%"
    log.info("Scan complete: %d checks across targets", summary.total)
    log.info("  PASS=%d FAIL=%d ERROR=%d MANUAL=%d NA=%d  score=%s",
             summary.passed, summary.failed, summary.error, summary.manual,
             summary.not_applicable, score)
    return summary


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Run one full invocation of the tool and return an exit code.

    This is the conductor. It performs the three pipeline stages in order --
    SETUP, SCAN, REPORTING -- and returns a number that tells the operating system
    (and any surrounding automation) how the run went:

        0  success -- the scan ran and reports were written. (Findings may still
                      exist; that is normal output, not a program failure --
                      unless --fail-on-findings was requested.)
        1  the scan ran, but findings were present AND --fail-on-findings was set
           (the CI gate tripped).
        2  the run could not even start -- usually a bad or missing config file.

    `argv` is normally left as None, which means "use whatever was typed on the
    real command line." Tests pass an explicit list of arguments here so they can
    drive the program without an actual terminal.
    """
    # ----------------------------------------------------------------- SETUP --
    # Read the command line, then set the on-screen verbosity. After this line,
    # `args` holds every option as a simple attribute (args.config, args.level...).
    args = build_parser().parse_args(argv)
    _setup_logging(args.verbose, args.quiet)

    # Load and validate everything the scan needs. This is wrapped in a try/except
    # because configuration problems are an expected, recoverable failure: rather
    # than crash with a confusing stack trace, we print a clear message and exit
    # with code 2 ("couldn't start"). After this block the inputs are concrete:
    #   targets    : list[Target]   -- the systems to scan
    #   benchmarks : list[str]      -- the default benchmark suites to run
    #   level      : int            -- 1 or 2
    try:
        targets, benchmarks, level = _load_inputs(args)
        benchmarks = _benchmarks_override(args, benchmarks)
    except ConfigError as exc:
        log.error("configuration error: %s", exc)
        return 2

    # Echo the plan back to the operator so the terminal record shows exactly what
    # was scanned and at which strictness level.
    log.info("Targets: %s", ", ".join(t.name for t in targets))
    log.info("Benchmarks: %s  | Level <= %d", ", ".join(benchmarks), level)

    # ------------------------------------------------------------------ SCAN --
    # The actual work. `scan` visits every (target x benchmark), opens the right
    # connection, runs each check, and collects the outcomes. The return value is
    # the heart of the whole program: one flat list, with a CheckResult for every
    # individual check on every benchmark on every target. Everything below is
    # just presentation of this one list.
    #   results : list[CheckResult]
    results = scan(targets, benchmarks=benchmarks, level=level)

    # ------------------------------------------------------------- REPORTING --
    # Turn that list of results into files on disk. `out_dir` is the destination
    # folder (created automatically by the reporters if missing). `generated_at`
    # is a single timestamp stamped onto the report so a reader knows when the
    # scan was taken; we use UTC for an unambiguous, timezone-independent record.
    out_dir = Path(args.output_dir)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    # The markdown FAILURE report is always written. It is the human-facing
    # document: a summary table plus the details of everything that needs action.
    md_path = out_dir / "cis-failure-report.md"
    MarkdownFailureReporter(generated_at=generated_at, level=level).write(results, md_path)
    log.info("Wrote failure report: %s", md_path)

    # The dense FULL report is written only on request. It is the complete,
    # machine-readable record of every check (passes included). We look the chosen
    # format's writer up in the registry, then name the file by that writer's own
    # file extension (e.g. ".csv").
    if args.full_report:
        reporter = _REPORT_FORMATS[args.report_format]()
        full_path = out_dir / f"cis-full-report.{reporter.extension}"
        reporter.write(results, full_path)
        log.info("Wrote full report: %s", full_path)

    # Print the scoreboard and keep the tally for the exit-code decision below.
    summary = _print_summary(results)

    # Final exit code. By default a completed scan is a "success" (0) even if it
    # found problems -- finding problems is the point. Only when the operator
    # explicitly asked to gate on findings (--fail-on-findings) do failures or
    # errors turn into a non-zero exit (1) that automation can detect and act on.
    if args.fail_on_findings and (summary.failed or summary.error):
        return 1
    return 0


# This is a standard Python idiom, not tool-specific behaviour. A `.py` file can
# be either RUN directly or IMPORTED by other code. `__name__` is a built-in
# variable Python sets to the string "__main__" only when this file is the one
# being run directly (as with `python -m cis_runner`). So this block means:
# "only when launched directly, actually start the program." When the file is
# imported instead (for example by the test suite), this block is skipped, so
# nothing runs by surprise.
#
# `sys.exit(main())` runs the conductor above and hands its return value (the
# 0/1/2 exit code) back to the operating system as the process's exit status.
# (`# pragma: no cover` is a note to the test-coverage tool to ignore this line;
# it has no effect on the program.)
if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
