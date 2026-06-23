"""CIS IBM DB2 **v11** database / instance check catalogue.

Composes the per-section sub-catalogues into the single list the runner consumes.
Each benchmark section lives in its own module so the files stay readable:

* 4.2 Secure the Database Catalog Views  -> db2_v11_database_checks_4_2.py
* 4.3 Secure the Database Catalog Tables -> db2_v11_database_checks_4_3.py

Add a section by writing a db2_v11_database_checks_<section>.py module that
exports a ``list[Check]``, then splice it into the list below. The DB2 v12
equivalent lives in :mod:`cis_runner.checks.db2_v12_database_checks`; keep the two
versions separate rather than branching on version within a check.
"""

from __future__ import annotations

from .base import Check
from .db2_v11_database_checks_4_2 import DB2_V11_DATABASE_CHECKS_4_2
from .db2_v11_database_checks_4_3 import DB2_V11_DATABASE_CHECKS_4_3

DB2_V11_DATABASE_CHECKS: list[Check] = [
    *DB2_V11_DATABASE_CHECKS_4_2,
    *DB2_V11_DATABASE_CHECKS_4_3,
]
