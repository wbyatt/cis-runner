"""CIS IBM DB2 database / instance check catalogue.

A representative subset of the CIS IBM DB2 Benchmark covering the instance
(DBM CFG), database (DB CFG), registry and privilege-grant recommendations.
Each entry maps to a real CIS recommendation; section numbers follow the
benchmark's structure. Extend by appending more :class:`Check` instances --
nothing else needs to change.
"""

from __future__ import annotations

from ..models import Severity
from .base import Check
from .helpers import (
    dbm_cfg_check,
    db_cfg_check,
    eq,
    gte,
    manual_check,
    one_of,
    registry_check,
    sql_no_rows_check,
    subset_of,
)

# Authentication mechanisms considered strong (credentials never sent in clear).
_STRONG_AUTH = ["SERVER_ENCRYPT", "DATA_ENCRYPT", "DATA_ENCRYPT_CMP",
                "KERBEROS", "KRB_SERVER_ENCRYPT", "GSSPLUGIN", "GSS_SERVER_ENCRYPT"]

DB2_DATABASE_CHECKS: list[Check] = [
    # --- 4 DB2 Configurations: instance (DBM CFG) ------------------------- #
    dbm_cfg_check(
        "4.1", "Use a secure database manager authentication mechanism",
        "AUTHENTICATION", one_of(_STRONG_AUTH),
        "AUTHENTICATION is one of: " + ", ".join(_STRONG_AUTH),
        section="4 DB2 Configurations",
        rationale="SERVER/CLIENT authentication transmits credentials without "
                  "encryption, exposing them to network interception.",
        remediation="db2 update dbm cfg using AUTHENTICATION SERVER_ENCRYPT",
        severity=Severity.HIGH),

    dbm_cfg_check(
        "4.2", "Secure incoming server connection authentication (SRVCON_AUTH)",
        "SRVCON_AUTH", one_of(_STRONG_AUTH),
        "SRVCON_AUTH is a strong, encrypting mechanism",
        section="4 DB2 Configurations",
        rationale="SRVCON_AUTH overrides AUTHENTICATION for incoming connections; "
                  "if left weak or unspecified, credentials may be sent in clear.",
        remediation="db2 update dbm cfg using SRVCON_AUTH SERVER_ENCRYPT",
        severity=Severity.HIGH),

    dbm_cfg_check(
        "4.3", "Disable unauthenticated federated access (FED_NOAUTH)",
        "FED_NOAUTH", eq("NO"), "FED_NOAUTH = NO",
        section="4 DB2 Configurations",
        rationale="FED_NOAUTH=YES bypasses authentication for federated access, "
                  "allowing unauthenticated use of data sources.",
        remediation="db2 update dbm cfg using FED_NOAUTH NO",
        severity=Severity.HIGH),

    dbm_cfg_check(
        "4.4", "Require authentication for cataloging (CATALOG_NOAUTH)",
        "CATALOG_NOAUTH", eq("NO"), "CATALOG_NOAUTH = NO",
        section="4 DB2 Configurations",
        rationale="CATALOG_NOAUTH=YES lets any user catalog/uncatalog databases "
                  "and nodes, enabling spoofing and redirection attacks.",
        remediation="db2 update dbm cfg using CATALOG_NOAUTH NO",
        severity=Severity.MEDIUM),

    dbm_cfg_check(
        "4.5", "Do not trust all clients (TRUST_ALLCLNTS)",
        "TRUST_ALLCLNTS", eq("NO"), "TRUST_ALLCLNTS = NO",
        section="4 DB2 Configurations",
        rationale="Trusting all clients allows untrusted, non-authenticating "
                  "clients to assert their own identity.",
        remediation="db2 update dbm cfg using TRUST_ALLCLNTS NO",
        level=2, severity=Severity.MEDIUM),

    dbm_cfg_check(
        "4.6", "Authenticate trusted clients at the server (TRUST_CLNTAUTH)",
        "TRUST_CLNTAUTH", eq("SERVER"), "TRUST_CLNTAUTH = SERVER",
        section="4 DB2 Configurations",
        rationale="TRUST_CLNTAUTH=CLIENT lets the client perform authentication, "
                  "which can be subverted by a malicious client.",
        remediation="db2 update dbm cfg using TRUST_CLNTAUTH SERVER",
        severity=Severity.MEDIUM),

    dbm_cfg_check(
        "4.7", "Disable instance discovery (DISCOVER)",
        "DISCOVER", eq("DISABLE"), "DISCOVER = DISABLE",
        section="4 DB2 Configurations",
        rationale="Discovery broadcasts the existence of the instance/databases, "
                  "aiding reconnaissance by attackers.",
        remediation="db2 update dbm cfg using DISCOVER DISABLE",
        severity=Severity.LOW),

    dbm_cfg_check(
        "4.8", "Disable instance from being discovered (DISCOVER_INST)",
        "DISCOVER_INST", eq("DISABLE"), "DISCOVER_INST = DISABLE",
        section="4 DB2 Configurations",
        rationale="Prevents this instance from advertising itself to discovery "
                  "requests on the network.",
        remediation="db2 update dbm cfg using DISCOVER_INST DISABLE",
        severity=Severity.LOW),

    dbm_cfg_check(
        "4.9", "Set diagnostic logging to capture security events (DIAGLEVEL)",
        "DIAGLEVEL", gte(3), "DIAGLEVEL >= 3",
        section="4 DB2 Configurations",
        rationale="A diagnostic level of at least 3 records errors and security-"
                  "relevant events needed for incident investigation.",
        remediation="db2 update dbm cfg using DIAGLEVEL 3",
        severity=Severity.LOW),

    dbm_cfg_check(
        "4.10", "Run fenced routines isolated (KEEPFENCED)",
        "KEEPFENCED", eq("NO"), "KEEPFENCED = NO",
        section="4 DB2 Configurations",
        rationale="KEEPFENCED=YES keeps fenced-mode processes alive between calls; "
                  "NO ensures isolation so a compromised routine can't persist.",
        remediation="db2 update dbm cfg using KEEPFENCED NO",
        level=2, severity=Severity.LOW),

    # --- 4 DB2 Configurations: database (DB CFG) -------------------------- #
    db_cfg_check(
        "4.20", "Enable the audit buffer (AUDIT_BUF_SZ)",
        "AUDIT_BUF_SZ", gte(1), "AUDIT_BUF_SZ > 0",
        section="4 DB2 Configurations",
        rationale="A zero audit buffer means audit records are written "
                  "synchronously or audit is effectively unbuffered, hurting both "
                  "reliability and performance of the audit trail.",
        remediation="db2 update db cfg for <DB> using AUDIT_BUF_SZ 1024",
        severity=Severity.MEDIUM),

    # --- 5 DB2 registry --------------------------------------------------- #
    registry_check(
        "5.1", "Restrict communication protocols (DB2COMM)",
        "DB2COMM", subset_of(["TCPIP", "SSL"]),
        "DB2COMM set and limited to TCPIP and/or SSL",
        section="5 DB2 Registry",
        rationale="Limiting listeners to required, secure protocols reduces the "
                  "network attack surface of the instance.",
        remediation="db2set DB2COMM=TCPIP   (or SSL where TLS is configured)",
        severity=Severity.LOW),

    # --- 7 Privileges & authorities (catalog grants) ---------------------- #
    sql_no_rows_check(
        "7.1", "Do not grant DBADM authority to PUBLIC",
        "SELECT GRANTEE FROM SYSCAT.DBAUTH "
        "WHERE GRANTEE = 'PUBLIC' AND DBADMAUTH = 'Y'",
        section="7 Privileges and Authorities",
        rationale="DBADM grants near-total control of the database; granting it "
                  "to PUBLIC gives every user administrative power.",
        remediation="REVOKE DBADM ON DATABASE FROM PUBLIC",
        expected="No DBADM grant to PUBLIC", severity=Severity.HIGH),

    sql_no_rows_check(
        "7.2", "Do not grant SECADM authority to PUBLIC",
        "SELECT GRANTEE FROM SYSCAT.DBAUTH "
        "WHERE GRANTEE = 'PUBLIC' AND SECURITYADMAUTH = 'Y'",
        section="7 Privileges and Authorities",
        rationale="SECADM controls security objects; it must be tightly held and "
                  "never granted to PUBLIC.",
        remediation="REVOKE SECADM ON DATABASE FROM PUBLIC",
        expected="No SECADM grant to PUBLIC", severity=Severity.HIGH),

    sql_no_rows_check(
        "7.4", "Restrict implicit object creation by PUBLIC",
        "SELECT GRANTEE FROM SYSCAT.DBAUTH WHERE GRANTEE = 'PUBLIC' AND "
        "(CREATETABAUTH = 'Y' OR BINDADDAUTH = 'Y' OR IMPLSCHEMAAUTH = 'Y')",
        section="7 Privileges and Authorities",
        rationale="CREATETAB / BINDADD / IMPLICIT_SCHEMA granted to PUBLIC let any "
                  "user create objects and schemas, complicating governance.",
        remediation="REVOKE CREATETAB, BINDADD, IMPLICIT_SCHEMA "
                    "ON DATABASE FROM PUBLIC",
        expected="No CREATETAB/BINDADD/IMPLICIT_SCHEMA grant to PUBLIC",
        level=2, severity=Severity.MEDIUM),

    sql_no_rows_check(
        "7.5", "Restrict PUBLIC access to the system catalog",
        "SELECT TABSCHEMA, TABNAME, CONTROLAUTH, INSERTAUTH, UPDATEAUTH, "
        "DELETEAUTH FROM SYSCAT.TABAUTH WHERE GRANTEE = 'PUBLIC' AND "
        "TABSCHEMA IN ('SYSCAT','SYSIBM','SYSSTAT') AND "
        "(CONTROLAUTH='Y' OR INSERTAUTH='Y' OR UPDATEAUTH='Y' OR DELETEAUTH='Y')",
        section="7 Privileges and Authorities",
        rationale="PUBLIC should never hold write/control privileges on system "
                  "catalog objects, which would allow metadata tampering.",
        remediation="REVOKE the offending privileges on the catalog object "
                    "from PUBLIC",
        expected="No PUBLIC write/control grants on SYSCAT/SYSIBM/SYSSTAT",
        level=2, severity=Severity.HIGH),

    # --- 8 General policy (manual) --------------------------------------- #
    manual_check(
        "8.1", "Review membership of the SYSADM/SYSCTRL/SYSMAINT groups",
        section="8 General Policies",
        rationale="System authority is granted via OS groups; membership must be "
                  "reviewed against least-privilege but cannot be judged purely "
                  "from configuration.",
        remediation="Review SYSADM_GROUP / SYSCTRL_GROUP / SYSMAINT_GROUP and "
                    "remove unnecessary members.",
        severity=Severity.MEDIUM),
]
