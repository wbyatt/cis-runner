"""CIS IBM DB2 **v12** host / operating-system check catalogue (scaffold).

This is the v12 counterpart of :mod:`cis_runner.checks.db2_v11_host_checks`. The
CIS IBM Db2 12 Benchmark has not yet been transcribed into this tool, so the
catalogue is intentionally empty apart from a single placeholder that keeps a v12
scan honest (a visible MANUAL "not yet implemented" result rather than a silent
zero-check pass).

To populate: mirror the v11 module -- import the same factory helpers from
``.helpers`` (``file_mode_check``, ``command_check``, ...) and append
:class:`Check` instances built from the v12 benchmark text, then delete the
placeholder below. Nothing else in the framework needs to change; the runner and
registry already point here.
"""

from __future__ import annotations

from ..models import Severity
from .base import Check
from .helpers import manual_check

DB2_V12_HOST_CHECKS: list[Check] = [
    # TODO(db2-v12): replace this placeholder with the CIS IBM Db2 12 host /
    # filesystem recommendations (directory & file permissions, OS hygiene).
    manual_check(
        "0.0", "CIS IBM DB2 v12 host benchmark not yet implemented",
        section="0 Scaffold (DB2 v12)",
        rationale="The CIS IBM Db2 12 Benchmark has not yet been transcribed into "
                  "this tool, so v12 host and filesystem hardening cannot be "
                  "assessed. This placeholder ensures a v12 scan reports an "
                  "explicit MANUAL result instead of a misleading clean pass.",
        remediation="Populate DB2_V12_HOST_CHECKS with the v12 recommendations "
                    "(mirror db2_v11_host_checks.py), then remove this "
                    "placeholder.",
        severity=Severity.MEDIUM),
]
