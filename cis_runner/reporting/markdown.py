"""Markdown failure report.

Focuses on what needs action: a summary table across every (target, benchmark),
then the full detail for each FAIL/ERROR, then a list of manual items to review.
Passing checks are counted but not listed -- the dense CSV report carries the
complete record.
"""

from __future__ import annotations

from typing import Optional

from ..models import CheckResult, RunSummary, Status
from .base import Group, Reporter, group_results


def _fmt_score(summary: RunSummary) -> str:
    pct = summary.score_pct
    return "n/a" if pct is None else f"{pct:.1f}%"


def _code_block(text: str) -> str:
    text = (text or "").rstrip()
    if not text:
        return ""
    return "\n```\n" + text + "\n```\n"


class MarkdownFailureReporter(Reporter):
    extension = "md"

    def __init__(self, *, generated_at: Optional[str] = None, level: int = 2) -> None:
        self.generated_at = generated_at
        self.level = level

    def render(self, results: list[CheckResult]) -> str:
        groups = group_results(results)
        overall = RunSummary.from_results(results)
        out: list[str] = []

        out.append("# CIS DB2 Benchmark — Failure Report")
        out.append("")
        if self.generated_at:
            out.append(f"_Generated: {self.generated_at}_")
        out.append(f"_Profile: CIS Level {self.level} and below_")
        out.append("")

        # -- overall line ----------------------------------------------------
        out.append(
            f"**Overall:** {overall.failed} failed · {overall.error} errored · "
            f"{overall.passed} passed · {overall.manual} manual "
            f"(score {_fmt_score(overall)})"
        )
        out.append("")

        # -- summary table ---------------------------------------------------
        out.append("## Summary")
        out.append("")
        out.append("| Target | Benchmark | Pass | Fail | Error | Manual | N/A | Score |")
        out.append("|---|---|---:|---:|---:|---:|---:|---:|")
        for g in groups:
            s = g.summary
            out.append(
                f"| {g.target} | {g.benchmark_name} | {s.passed} | {s.failed} | "
                f"{s.error} | {s.manual} | {s.not_applicable} | {_fmt_score(s)} |"
            )
        out.append("")

        # -- findings --------------------------------------------------------
        total_findings = sum(len(g.findings) for g in groups)
        out.append(f"## Findings ({total_findings})")
        out.append("")
        if total_findings == 0:
            out.append("No failures or errors. 🎉")
            out.append("")
        else:
            for g in groups:
                if not g.findings:
                    continue
                out.append(f"### {g.target} — {g.benchmark_name}")
                out.append("")
                for r in g.findings:
                    out.extend(self._render_finding(r))
                    out.append("")

        # -- manual items ----------------------------------------------------
        manual = [r for g in groups for r in g.manual]
        if manual:
            out.append(f"## Manual review required ({len(manual)})")
            out.append("")
            out.append("| Target | ID | Title | Section |")
            out.append("|---|---|---|---|")
            for r in manual:
                out.append(f"| {r.target} | {r.check_id} | {r.title} | {r.section} |")
            out.append("")

        return "\n".join(out).rstrip() + "\n"

    def _render_finding(self, r: CheckResult) -> list[str]:
        tag = "ERROR" if r.status == Status.ERROR else "FAIL"
        lines = [
            f"#### [{tag}] {r.check_id} {r.title}",
            "",
            f"- **Severity:** {r.severity.value} · **Level:** {r.level} · "
            f"**Section:** {r.section}",
            f"- **Expected:** {r.expected or '—'}",
            f"- **Actual:** {r.actual or '—'}",
        ]
        if r.status == Status.ERROR and r.error:
            lines.append(f"- **Error:** {r.error}")
        elif r.message:
            lines.append(f"- **Note:** {r.message}")
        lines.append(f"- **Rationale:** {r.rationale}")
        lines.append(f"- **Remediation:** `{r.remediation}`")
        if r.evidence:
            lines.append(f"- **Evidence:**{_code_block(r.evidence)}")
        return lines
