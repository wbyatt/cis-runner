"""Command-line interface.

Examples::

    # Scan from a config file, Level 1 only, CSV + markdown into ./out
    python -m cis_runner -c config/targets.yaml --level 1 --full-report -o out

    # CI gate: non-zero exit if anything fails
    python -m cis_runner -c config/targets.yaml --fail-on-findings
"""

from __future__ import annotations

import argparse
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Sequence

from .config import ConfigError, load_config
from .models import CheckResult, RunSummary
from .reporting import CSVReporter, MarkdownFailureReporter
from .runners import BENCHMARK_RUNNERS
from .scan import scan

log = logging.getLogger("cis_runner")

_REPORT_FORMATS = {"csv": CSVReporter}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cis_runner",
        description="Run CIS DB2 benchmarks (host + database) against a fleet of "
                    "DB2 targets and emit a markdown failure report.")
    p.add_argument("-c", "--config", required=True,
                   help="path to targets config (YAML or JSON)")
    p.add_argument("-o", "--output-dir", default="reports",
                   help="directory for report output (default: reports)")
    p.add_argument("--level", type=int, choices=(1, 2),
                   help="CIS profile level to run (overrides config default)")
    p.add_argument("--benchmarks",
                   help="comma-separated benchmarks to run "
                        f"(choices: {', '.join(BENCHMARK_RUNNERS)})")
    p.add_argument("--full-report", action="store_true",
                   help="also emit the dense full report of every check")
    p.add_argument("--report-format", default="csv", choices=sorted(_REPORT_FORMATS),
                   help="format for the dense full report (default: csv)")
    p.add_argument("--fail-on-findings", action="store_true",
                   help="exit non-zero if any check FAILs or ERRORs")
    p.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    p.add_argument("-q", "--quiet", action="store_true", help="warnings and errors only")
    return p


def _setup_logging(verbose: bool, quiet: bool) -> None:
    level = logging.INFO
    if verbose:
        level = logging.DEBUG
    elif quiet:
        level = logging.WARNING
    logging.basicConfig(level=level, format="%(levelname)s %(name)s: %(message)s")


def _load_inputs(args: argparse.Namespace):
    """Return (targets, benchmarks, level) from the config file."""
    cfg = load_config(args.config)
    benchmarks = cfg.benchmarks
    level = args.level or cfg.level
    return cfg.targets, benchmarks, level


def _benchmarks_override(args: argparse.Namespace, default: Sequence[str]) -> list[str]:
    if not args.benchmarks:
        return list(default)
    chosen = [b.strip() for b in args.benchmarks.split(",") if b.strip()]
    unknown = [b for b in chosen if b not in BENCHMARK_RUNNERS]
    if unknown:
        raise ConfigError(f"unknown benchmark(s): {unknown}; "
                          f"choices: {sorted(BENCHMARK_RUNNERS)}")
    return chosen


def _print_summary(results: list[CheckResult]) -> RunSummary:
    summary = RunSummary.from_results(results)
    score = "n/a" if summary.score_pct is None else f"{summary.score_pct:.1f}%"
    log.info("Scan complete: %d checks across targets", summary.total)
    log.info("  PASS=%d FAIL=%d ERROR=%d MANUAL=%d NA=%d  score=%s",
             summary.passed, summary.failed, summary.error, summary.manual,
             summary.not_applicable, score)
    return summary


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    _setup_logging(args.verbose, args.quiet)

    try:
        targets, benchmarks, level = _load_inputs(args)
        benchmarks = _benchmarks_override(args, benchmarks)
    except ConfigError as exc:
        log.error("configuration error: %s", exc)
        return 2

    log.info("Targets: %s", ", ".join(t.name for t in targets))
    log.info("Benchmarks: %s  | Level <= %d", ", ".join(benchmarks), level)

    results = scan(targets, benchmarks=benchmarks, level=level)

    out_dir = Path(args.output_dir)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    md_path = out_dir / "cis-failure-report.md"
    MarkdownFailureReporter(generated_at=generated_at, level=level).write(results, md_path)
    log.info("Wrote failure report: %s", md_path)

    if args.full_report:
        reporter = _REPORT_FORMATS[args.report_format]()
        full_path = out_dir / f"cis-full-report.{reporter.extension}"
        reporter.write(results, full_path)
        log.info("Wrote full report: %s", full_path)

    summary = _print_summary(results)

    if args.fail_on_findings and (summary.failed or summary.error):
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
