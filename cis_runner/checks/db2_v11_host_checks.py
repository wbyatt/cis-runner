"""CIS IBM DB2 **v11** host / operating-system check catalogue.

These run over SSH against the DB2 host and cover the benchmark's filesystem
permission and OS-hygiene recommendations (section 3, plus OS items). Paths are
templated against the target's DB2 layout (see :class:`HostContext`).

The DB2 v12 equivalent lives in :mod:`cis_runner.checks.db2_v12_host_checks`;
keep the two catalogues separate rather than branching on version within a check.
"""

from __future__ import annotations

from ..models import CheckOutcome, Severity, Status
from .base import Check, HostContext
from .helpers import command_check, file_mode_check

DB2_V11_HOST_CHECKS: list[Check] = [
    # --- 3 DB2 Directory and File Permissions ---------------------------- #
    file_mode_check(
        "3.1", "Secure the instance home directory",
        "{instance_home}", forbid_bits=0o002, owner_attr="instance_owner",
        section="3 DB2 Directory and File Permissions",
        rationale="A world-writable instance home lets any local user plant or "
                  "alter scripts and profiles executed by the instance owner.",
        remediation="chown <instance_owner> <home>; chmod o-w <home>",
        severity=Severity.HIGH,
        missing_status=Status.ERROR),

    file_mode_check(
        "3.2", "Secure the sqllib directory",
        "{sqllib}", forbid_bits=0o022, owner_attr="instance_owner",
        section="3 DB2 Directory and File Permissions",
        rationale="sqllib holds the instance binaries and configuration; group/"
                  "world write would allow tampering with the running instance.",
        remediation="chown <instance_owner> <home>/sqllib; chmod go-w <home>/sqllib",
        severity=Severity.HIGH,
        missing_status=Status.ERROR),

    file_mode_check(
        "3.3", "Secure the instance environment scripts (db2profile)",
        "{sqllib}/db2profile", forbid_bits=0o002,
        section="3 DB2 Directory and File Permissions",
        rationale="db2profile is sourced into the instance owner's shell; if "
                  "world-writable it becomes a trivial privilege-escalation path.",
        remediation="chmod o-w <home>/sqllib/db2profile",
        severity=Severity.HIGH),

    file_mode_check(
        "3.4", "Secure the DB2 runtime library",
        "{install_path}/lib64/libdb2.so.1", forbid_bits=0o002,
        section="3 DB2 Directory and File Permissions",
        rationale="A writable runtime library can be replaced with a trojaned "
                  "version executed by every DB2 process.",
        remediation="chmod o-w <install>/lib64/libdb2.so.1",
        severity=Severity.HIGH),

    file_mode_check(
        "3.5", "Secure the diagnostic dump directory",
        "{sqllib}/db2dump", forbid_bits=0o007,
        section="3 DB2 Directory and File Permissions",
        rationale="Diagnostic dumps can contain sensitive data; the directory "
                  "should not be accessible to other users.",
        remediation="chmod o-rwx <home>/sqllib/db2dump",
        level=2, severity=Severity.MEDIUM,
        missing_status=Status.NOT_APPLICABLE),

    command_check(
        "3.6", "No world-writable files under sqllib",
        lambda ctx: f"find '{ctx.sqllib}' -xdev -type f -perm -0002 2>/dev/null | head -n 20",
        lambda res: (
            CheckOutcome.passed(expected="No world-writable files under sqllib",
                                actual="none found")
            if res.ok and not res.out
            else CheckOutcome.failed(
                expected="No world-writable files under sqllib",
                actual=f"{len(res.out.splitlines())} world-writable file(s)",
                evidence=res.out) if res.ok
            else CheckOutcome.error(f"find failed: {res.stderr.strip() or res.exit_code}")
        ),
        section="3 DB2 Directory and File Permissions",
        rationale="Any world-writable file in the instance tree is a tampering "
                  "vector for code or configuration executed by the instance.",
        remediation="Identify and chmod o-w each reported file.",
        severity=Severity.MEDIUM),

    # --- OS hardening ----------------------------------------------------- #
    command_check(
        "3.7", "Instance owner umask is 022 or stricter",
        lambda ctx: ctx.as_owner("umask"),
        lambda res: _verdict_umask(res),
        section="2 Operating System Hardening",
        rationale="A permissive umask causes new instance files to be created "
                  "group/world accessible, undermining the permission baseline.",
        remediation="Set 'umask 022' (or stricter) in the instance owner's "
                    "profile / db2profile.",
        severity=Severity.MEDIUM),

    # --- 6 Database maintenance ------------------------------------------ #
    command_check(
        "6.1", "Remove the SAMPLE database",
        lambda ctx: ctx.as_owner("db2 list database directory"),
        lambda res: _verdict_no_sample(res),
        section="6 Database Maintenance",
        rationale="The SAMPLE database ships with well-known objects and default "
                  "access, and has no place in a production instance.",
        remediation="db2 drop database SAMPLE",
        severity=Severity.LOW),
]


# --------------------------------------------------------------------------- #
# Custom verdict functions
# --------------------------------------------------------------------------- #
def _verdict_umask(res) -> CheckOutcome:
    if not res.ok or not res.out:
        return CheckOutcome.error(f"could not read umask: "
                                  f"{res.stderr.strip() or res.exit_code}")
    # umask prints an octal mask; parse the last whitespace token as octal.
    token = res.out.split()[-1]
    try:
        mask = int(token, 8)
    except ValueError:
        return CheckOutcome.error(f"unexpected umask output: {res.out!r}")
    # 022 forbids group+other write. Require those bits to be present in the mask.
    required = 0o022
    if (mask & required) == required:
        return CheckOutcome.passed(expected="umask masks group/other write (>=022)",
                                   actual=f"umask={token}")
    return CheckOutcome.failed(expected="umask masks group/other write (>=022)",
                               actual=f"umask={token}",
                               evidence="group/other write not masked")


def _verdict_no_sample(res) -> CheckOutcome:
    if not res.ok:
        return CheckOutcome.error(f"could not list databases: "
                                  f"{res.stderr.strip() or res.exit_code}")
    found = any("SAMPLE" in line.upper() for line in res.out.splitlines())
    if found:
        return CheckOutcome.failed(expected="SAMPLE database absent",
                                   actual="SAMPLE database present",
                                   evidence="db2 list database directory lists SAMPLE")
    return CheckOutcome.passed(expected="SAMPLE database absent",
                               actual="not present")
