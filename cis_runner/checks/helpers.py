"""Factory helpers for declaring checks concisely.

Most CIS items follow a handful of shapes ("config param must equal X", "file
must not be world-writable", ...). These factories capture those shapes so the
catalogues read like a spec rather than boilerplate. Anything that doesn't fit
can still be written as a plain ``evaluate`` function and wrapped in a
:class:`~cis_runner.checks.base.Check` directly.
"""

from __future__ import annotations

from typing import Callable, Iterable, Optional

from ..models import CheckOutcome, Severity, Status
from .base import Check, Db2DbContext, HostContext

# --------------------------------------------------------------------------- #
# Value predicates (operate on normalised strings)
# --------------------------------------------------------------------------- #
Predicate = Callable[[str], bool]


def _norm(value: object) -> str:
    return str(value).strip().upper()


def eq(expected: object) -> Predicate:
    return lambda v: _norm(v) == _norm(expected)


def neq(expected: object) -> Predicate:
    return lambda v: _norm(v) != _norm(expected)


def one_of(options: Iterable[object]) -> Predicate:
    allowed = {_norm(o) for o in options}
    return lambda v: _norm(v) in allowed


def none_of(options: Iterable[object]) -> Predicate:
    blocked = {_norm(o) for o in options}
    return lambda v: _norm(v) not in blocked


def to_int(value: object) -> Optional[int]:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def gte(threshold: int) -> Predicate:
    def _p(v: str) -> bool:
        n = to_int(v)
        return n is not None and n >= threshold
    return _p


def subset_of(allowed: Iterable[str], *, sep: str = ",") -> Predicate:
    """For list-valued settings (e.g. DB2COMM): every token must be allowed and
    at least one token must be present."""
    allowed_set = {_norm(a) for a in allowed}

    def _p(v: str) -> bool:
        tokens = [t for t in (_norm(x) for x in str(v).split(sep)) if t]
        return bool(tokens) and all(t in allowed_set for t in tokens)
    return _p


# --------------------------------------------------------------------------- #
# Database-config check factories
# --------------------------------------------------------------------------- #
def _cfg_check(scope: str, getter_name: str):
    def factory(check_id: str, title: str, param: str, predicate: Predicate,
                expected: str, *, section: str, rationale: str, remediation: str,
                level: int = 1, severity: Severity = Severity.MEDIUM) -> Check:
        def evaluate(ctx: Db2DbContext) -> CheckOutcome:
            getter = getattr(ctx, getter_name)
            value = getter(param)
            actual = f"{param} = {value or '(unset)'}"
            if predicate(value):
                return CheckOutcome.passed(expected=expected, actual=actual)
            return CheckOutcome.failed(expected=expected, actual=actual,
                                       evidence=f"{scope} config {actual}")
        return Check(id=check_id, title=title, section=section, rationale=rationale,
                     remediation=remediation, evaluate=evaluate, level=level,
                     severity=severity)
    return factory


dbm_cfg_check = _cfg_check("DBM", "dbm")
db_cfg_check = _cfg_check("DB", "db")


def registry_check(check_id: str, title: str, var: str, predicate: Predicate,
                   expected: str, *, section: str, rationale: str, remediation: str,
                   level: int = 1, severity: Severity = Severity.MEDIUM) -> Check:
    def evaluate(ctx: Db2DbContext) -> CheckOutcome:
        value = ctx.reg(var)
        actual = f"{var} = {value or '(unset)'}"
        if predicate(value):
            return CheckOutcome.passed(expected=expected, actual=actual)
        return CheckOutcome.failed(expected=expected, actual=actual,
                                   evidence=f"registry {actual}")
    return Check(id=check_id, title=title, section=section, rationale=rationale,
                 remediation=remediation, evaluate=evaluate, level=level, severity=severity)


def sql_no_rows_check(check_id: str, title: str, sql: str, *, section: str,
                      rationale: str, remediation: str, expected: str,
                      level: int = 1, severity: Severity = Severity.MEDIUM) -> Check:
    """Passes when the query returns no rows. Use for "no over-grant exists"
    style checks where each returned row is a violation."""

    def evaluate(ctx: Db2DbContext) -> CheckOutcome:
        rows = ctx.query(sql)
        if not rows:
            return CheckOutcome.passed(expected=expected, actual="0 offending rows")
        sample = "; ".join(_row_to_str(r) for r in rows[:10])
        return CheckOutcome.failed(expected=expected,
                                   actual=f"{len(rows)} offending row(s)",
                                   evidence=sample)
    return Check(id=check_id, title=title, section=section, rationale=rationale,
                 remediation=remediation, evaluate=evaluate, level=level, severity=severity)


def manual_check(check_id: str, title: str, *, section: str, rationale: str,
                 remediation: str, level: int = 1,
                 severity: Severity = Severity.MEDIUM,
                 evaluate: Optional[Callable[[object], CheckOutcome]] = None) -> Check:
    """A recommendation that can't be fully automated. Reported as MANUAL with
    any collected context; never silently passed."""

    def _default(_ctx: object) -> CheckOutcome:
        return CheckOutcome.manual()

    return Check(id=check_id, title=title, section=section, rationale=rationale,
                 remediation=remediation, evaluate=evaluate or _default, level=level,
                 severity=severity, automated=False)


# --------------------------------------------------------------------------- #
# Host check factories
# --------------------------------------------------------------------------- #
# stat format: octal mode | owner | group, pipe-separated for safe parsing.
_STAT_FMT = "%a|%U|%G"


def _stat(ctx: HostContext, path: str):
    res = ctx.run(f"stat -c '{_STAT_FMT}' '{path}' 2>/dev/null")
    if not res.ok or "|" not in res.out:
        return None, res
    mode_s, owner, group = (res.out.split("|") + ["", "", ""])[:3]
    try:
        mode = int(mode_s, 8)
    except ValueError:
        return None, res
    return (mode, owner, group), res


def file_mode_check(check_id: str, title: str, path_attr: str, *,
                    forbid_bits: int, owner_attr: Optional[str] = None,
                    section: str, rationale: str, remediation: str, level: int = 1,
                    severity: Severity = Severity.MEDIUM,
                    missing_status: Status = Status.NOT_APPLICABLE) -> Check:
    """Fails if any of ``forbid_bits`` permission bits are set (e.g. ``0o002``
    for world-writable, ``0o022`` to also forbid group-write), and optionally if
    the owner doesn't match.

    ``path_attr`` is rendered with the context so paths can reference layout,
    e.g. ``"{sqllib}/db2profile"`` or ``"{install_path}/lib64/libdb2.so.1"``.
    """

    def evaluate(ctx: HostContext) -> CheckOutcome:
        path = path_attr.format(instance_home=ctx.instance_home, sqllib=ctx.sqllib,
                                install_path=ctx.install_path,
                                instance_owner=ctx.instance_owner)
        parsed, res = _stat(ctx, path)
        if parsed is None:
            return CheckOutcome(missing_status, expected=f"{path} secured",
                                actual="path not found / not readable",
                                evidence=(res.stderr or res.stdout).strip())
        mode, owner, _group = parsed
        problems = []
        bad_bits = mode & forbid_bits
        if bad_bits:
            problems.append(f"disallowed permission bits {oct(bad_bits)} set")
        expected_owner = None
        if owner_attr is not None:
            expected_owner = getattr(ctx, owner_attr)
            if owner != expected_owner:
                problems.append(f"owner is {owner!r}, expected {expected_owner!r}")
        actual = f"{path} mode={oct(mode)} owner={owner}"
        expected = f"{path} without {oct(forbid_bits)} bits"
        if expected_owner:
            expected += f", owned by {expected_owner}"
        if problems:
            return CheckOutcome.failed(expected=expected, actual=actual,
                                       evidence="; ".join(problems))
        return CheckOutcome.passed(expected=expected, actual=actual)

    return Check(id=check_id, title=title, section=section, rationale=rationale,
                 remediation=remediation, evaluate=evaluate, level=level, severity=severity)


def command_check(check_id: str, title: str,
                  command: Callable[[HostContext], str],
                  verdict: Callable[["object"], CheckOutcome], *,
                  section: str, rationale: str, remediation: str, level: int = 1,
                  severity: Severity = Severity.MEDIUM) -> Check:
    """Generic host check: build a command from the context, run it, and let
    ``verdict(CommandResult)`` decide the outcome."""

    def evaluate(ctx: HostContext) -> CheckOutcome:
        res = ctx.run(command(ctx))
        return verdict(res)

    return Check(id=check_id, title=title, section=section, rationale=rationale,
                 remediation=remediation, evaluate=evaluate, level=level, severity=severity)


# --------------------------------------------------------------------------- #
# Small utilities
# --------------------------------------------------------------------------- #
def _row_to_str(row: dict) -> str:
    return ", ".join(f"{k}={str(v).strip()}" for k, v in row.items())
