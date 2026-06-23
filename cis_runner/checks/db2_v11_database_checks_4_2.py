"""CIS IBM DB2 v11 -- section 4.2: Secure the Database Catalog Views.

The 48 SYSCAT / SYSSTAT catalog-view access recommendations (CIS 4.2.1-4.2.48).
Each is a "no rows" check over SYSCAT.TABAUTH: a row granting SELECT to PUBLIC is
a violation, so a pass means PUBLIC holds no SELECT on the view. This list is
composed into DB2_V11_DATABASE_CHECKS by db2_v11_database_checks.py.
"""

from __future__ import annotations

from ..models import Severity
from .base import Check
from .helpers import sql_no_rows_check

DB2_V11_DATABASE_CHECKS_4_2: list[Check] = [
    sql_no_rows_check(
        "4.2.1", "Restrict Access to SYSCAT.AUDITPOLICIES",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'AUDITPOLICIES' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="This view contains sensitive information about the auditing "
                  "security for this database. Access to the audit policies may "
                  "aid attackers in avoiding detection.",
        remediation="REVOKE SELECT ON SYSCAT.AUDITPOLICIES FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.AUDITPOLICIES to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.2", "Restrict Access to SYSCAT.AUDITUSE",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'AUDITUSE' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="This view contains sensitive information about the types of "
                  "objects being audited. Access to the audit policy may aid "
                  "attackers in avoiding detection.",
        remediation="REVOKE SELECT ON SYSCAT.AUDITUSE FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.AUDITUSE to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.3", "Restrict Access to SYSCAT.COLAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'COLAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="This view contains the column privileges granted to the user, "
                  "group, or role in the database and may be used as an attack "
                  "vector.",
        remediation="REVOKE SELECT ON SYSCAT.COLAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.COLAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.4", "Restrict Access to SYSCAT.COLDIST",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'COLDIST' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSCAT "
                  "views. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSCAT.COLDIST view from "
                  "PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSCAT.COLDIST FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.COLDIST to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.5", "Restrict Access to SYSCAT.COLGROUPDIST",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'COLGROUPDIST' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSCAT "
                  "views. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSCAT.COLGROUPDIST view "
                  "from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSCAT.COLGROUPDIST FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.COLGROUPDIST to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.6", "Restrict Access to SYSCAT.COLUMNS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'COLUMNS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSCAT "
                  "views. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSCAT.COLUMNS view from "
                  "PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSCAT.COLUMNS FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.COLUMNS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.7", "Restrict Access to SYSCAT.CONTEXTATTRIBUTES",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'CONTEXTATTRIBUTES' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSCAT "
                  "views. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSCAT.CONTEXTATTRIBUTES "
                  "view from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSCAT.CONTEXTATTRIBUTES FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.CONTEXTATTRIBUTES to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.8", "Restrict Access to SYSCAT.CONTEXTS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'CONTEXTS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSCAT "
                  "views. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSCAT.CONTEXTS view from "
                  "PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSCAT.CONTEXTS FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.CONTEXTS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.9", "Restrict Access to SYSCAT.CONTROLDEP",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'CONTROLDEP' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSCAT "
                  "views. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSCAT.CONTROLDEP view "
                  "from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSCAT.CONTROLDEP FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.CONTROLDEP to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.10", "Restrict Access to SYSCAT.CONTROLS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'CONTROLS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSCAT "
                  "views. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSCAT.CONTROLS view from "
                  "PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSCAT.CONTROLS FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.CONTROLS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.11", "Restrict Access to SYSCAT.DBAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'DBAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="This view contains all the grants in the database and may be "
                  "used as an attack vector.",
        remediation="REVOKE SELECT ON SYSCAT.DBAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.DBAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.12", "Restrict Access to SYSCAT.EVENTS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'EVENTS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="The types of events that the database is monitoring should "
                  "not be made readily available to the public.",
        remediation="REVOKE SELECT ON SYSCAT.EVENTS FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.EVENTS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.13", "Restrict Access to SYSCAT.EVENTTABLES",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'EVENTTABLES' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="PUBLIC should not have access to see the target name of the "
                  "event monitoring table.",
        remediation="REVOKE SELECT ON SYSCAT.EVENTTABLES FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.EVENTTABLES to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.14", "Restrict Access to SYSCAT.EXTERNALTABLEOPTIONS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'EXTERNALTABLEOPTIONS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSCAT "
                  "views. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the "
                  "SYSCAT.EXTERNALTABLEOPTIONS view from PUBLIC to reduce risk "
                  "to the organization's data.",
        remediation="REVOKE SELECT ON SYSCAT.EXTERNALTABLEOPTIONS FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.EXTERNALTABLEOPTIONS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.15", "Restrict Access to SYSCAT.INDEXAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'INDEXAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="The list of all users with access to an index should not be "
                  "exposed to the public.",
        remediation="REVOKE SELECT ON SYSCAT.INDEXAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.INDEXAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.16", "Restrict Access to SYSCAT.MODULEAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'MODULEAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSCAT "
                  "views. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSCAT.MODULEAUTH view "
                  "from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSCAT.MODULEAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.MODULEAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.17", "Restrict Access to SYSCAT.PACKAGEAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'PACKAGEAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="The list of all users with access to a package should not be "
                  "exposed to the public.",
        remediation="REVOKE SELECT ON SYSCAT.PACKAGEAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.PACKAGEAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.18", "Restrict Access to SYSCAT.PACKAGES",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'PACKAGES' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="The names of packages created in the database can be used as "
                  "an entry point if a vulnerable package exists.",
        remediation="REVOKE SELECT ON SYSCAT.PACKAGES FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.PACKAGES to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.19", "Restrict Access to SYSCAT.PASSTHRUAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'PASSTHRUAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="The ability to see which accounts have the pass-through "
                  "privilege could allow an attacker to exploit these accounts "
                  "to access another data source.",
        remediation="REVOKE SELECT ON SYSCAT.PASSTHRUAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.PASSTHRUAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.20", "Restrict Access to SYSCAT.ROLEAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'ROLEAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="PUBLIC should not have access to see the grants of the roles "
                  "because this could be used as a point of exploit.",
        remediation="REVOKE SELECT ON SYSCAT.ROLEAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.ROLEAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.21", "Restrict Access to SYSCAT.ROLES",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'ROLES' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="PUBLIC should not have access to see all the roles because "
                  "this could be used as a point of exploit.",
        remediation="REVOKE SELECT ON SYSCAT.ROLES FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.ROLES to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.22", "Restrict Access to SYSCAT.ROUTINEAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'ROUTINEAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="PUBLIC should not have access to see all the users because "
                  "this could be used as a point of exploit.",
        remediation="REVOKE SELECT ON SYSCAT.ROUTINEAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.ROUTINEAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.23", "Restrict Access to SYSCAT.ROUTINES",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'ROUTINES' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="User-defined functions and routines should not be exposed to "
                  "the public for exploits.",
        remediation="REVOKE SELECT ON SYSCAT.ROUTINES FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.ROUTINES to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.24", "Restrict Access to SYSCAT.SECURITYLABELACCESS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'SECURITYLABELACCESS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSCAT "
                  "views. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSCAT.SECURITYLABELACCESS "
                  "view from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSCAT.SECURITYLABELACCESS FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.SECURITYLABELACCESS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.25", "Restrict Access to SYSCAT.SECURITYLABELCOMPONENTELEMENTS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'SECURITYLABELCOMPONENTELEMENTS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSCAT "
                  "views. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the "
                  "SYSCAT.SECURITYLABELCOMPONENTELEMENTS view from PUBLIC to "
                  "reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSCAT.SECURITYLABELCOMPONENTELEMENTS FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.SECURITYLABELCOMPONENTELEMENTS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.26", "Restrict Access to SYSCAT.SECURITYLABELCOMPONENTS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'SECURITYLABELCOMPONENTS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSCAT "
                  "views. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the "
                  "SYSCAT.SECURITYLABELCOMPONENTS view from PUBLIC to reduce "
                  "risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSCAT.SECURITYLABELCOMPONENTS FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.SECURITYLABELCOMPONENTS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.27", "Restrict Access to SYSCAT.SECURITYLABELS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'SECURITYLABELS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSCAT "
                  "views. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSCAT.SECURITYLABELS view "
                  "from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSCAT.SECURITYLABELS FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.SECURITYLABELS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.28", "Restrict Access to SYSCAT.SECURITYPOLICIES",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'SECURITYPOLICIES' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="PUBLIC should not be able to view all the database security "
                  "policies.",
        remediation="REVOKE SELECT ON SYSCAT.SECURITYPOLICIES FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.SECURITYPOLICIES to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.29", "Restrict Access to SYSCAT.SECURITYPOLICYCOMPONENTRULES",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'SECURITYPOLICYCOMPONENTRULES' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSCAT "
                  "views. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the "
                  "SYSCAT.SECURITYPOLICYCOMPONENTRULES view from PUBLIC to "
                  "reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSCAT.SECURITYPOLICYCOMPONENTRULES FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.SECURITYPOLICYCOMPONENTRULES to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.30", "Restrict Access to SYSCAT.SECURITYPOLICYEXEMPTIONS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'SECURITYPOLICYEXEMPTIONS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="PUBLIC should not be able to view all the exemptions to the "
                  "database security policies.",
        remediation="REVOKE SELECT ON SYSCAT.SECURITYPOLICYEXEMPTIONS FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.SECURITYPOLICYEXEMPTIONS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.31", "Restrict Access to SYSCAT.SERVEROPTIONS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'SERVEROPTIONS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSCAT "
                  "views. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSCAT.SERVEROPTIONS view "
                  "from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSCAT.SERVEROPTIONS FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.SERVEROPTIONS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.32", "Restrict Access to SYSCAT.SCHEMAAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'SCHEMAAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="PUBLIC should not have access to see all the users because "
                  "this could be used as a point of exploit.",
        remediation="REVOKE SELECT ON SYSCAT.SCHEMAAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.SCHEMAAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.33", "Restrict Access to SYSCAT.SCHEMATA",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'SCHEMATA' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="PUBLIC should not have access to see all the schema names in "
                  "the database because this could be used as a point of "
                  "exploit.",
        remediation="REVOKE SELECT ON SYSCAT.SCHEMATA FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.SCHEMATA to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.34", "Restrict Access to SYSCAT.SEQUENCEAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'SEQUENCEAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="PUBLIC should not have access to see all the granted access "
                  "of a sequence in the database because this could be used as a "
                  "point of exploit.",
        remediation="REVOKE SELECT ON SYSCAT.SEQUENCEAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.SEQUENCEAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.35", "Restrict Access to SYSCAT.STATEMENTS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'STATEMENTS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="PUBLIC should not have access to the SQL statements of a "
                  "database package. This could lead to an exploit.",
        remediation="REVOKE SELECT ON SYSCAT.STATEMENTS FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.STATEMENTS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.36", "Restrict Access to SYSCAT.STATEMENTTEXTS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'STATEMENTTEXTS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSCAT "
                  "views. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSCAT.STATEMENTTEXTS view "
                  "from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSCAT.STATEMENTTEXTS FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.STATEMENTTEXTS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.37", "Restrict Access to SYSCAT.SURROGATEAUTHIDS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'SURROGATEAUTHIDS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="PUBLIC should not be able to view the names of all the "
                  "surrogate accounts with SETSESSIONUSER privilege.",
        remediation="REVOKE SELECT ON SYSCAT.SURROGATEAUTHIDS FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.SURROGATEAUTHIDS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.38", "Restrict Access to SYSCAT.TABAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'TABAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="PUBLIC should not have access to the grants of views and "
                  "tables in a database. This could lead to an exploit.",
        remediation="REVOKE SELECT ON SYSCAT.TABAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.TABAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.39", "Restrict Access to SYSCAT.TBSPACEAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'TBSPACEAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="PUBLIC should not have access to the grants of the "
                  "tablespaces in a database. This could lead to an exploit.",
        remediation="REVOKE SELECT ON SYSCAT.TBSPACEAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.TBSPACEAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.40", "Restrict Access to SYSCAT.USEROPTIONS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'USEROPTIONS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSCAT "
                  "views. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSCAT.USEROPTIONS view "
                  "from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSCAT.USEROPTIONS FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.USEROPTIONS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.41", "Restrict Access to SYSCAT.VARIABLEAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'VARIABLEAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSCAT "
                  "views. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSCAT.VARIABLEAUTH view "
                  "from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSCAT.VARIABLEAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.VARIABLEAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.42", "Restrict Access to SYSCAT.VARIABLES",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'VARIABLES' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSCAT "
                  "views. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSCAT.VARIABLES view from "
                  "PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSCAT.VARIABLES FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.VARIABLES to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.43", "Restrict Access to SYSCAT.WORKLOADAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'WORKLOADAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSCAT "
                  "views. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSCAT.WORKLOADAUTH from "
                  "PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSCAT.WORKLOADAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.WORKLOADAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.44", "Restrict Access to SYSCAT.WRAPOPTIONS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'WRAPOPTIONS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSCAT "
                  "views. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSCAT.WRAPOPTIONS view "
                  "from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSCAT.WRAPOPTIONS FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.WRAPOPTIONS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.45", "Restrict Access to SYSCAT.XSROBJECTAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSCAT' AND TABNAME = 'XSROBJECTAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSCAT "
                  "views. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSCAT.XSROBJECTAUTH view "
                  "from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSCAT.XSROBJECTAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSCAT.XSROBJECTAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.46", "Restrict Access to SYSSTAT.COLDIST",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSSTAT' AND TABNAME = 'COLDIST' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for "
                  "SYSSTAT views. Therefore, it is strongly recommended to "
                  "explicitly REVOKE the SELECT privilege on the SYSSTAT.COLDIST "
                  "view from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSSTAT.COLDIST FROM PUBLIC",
        expected="No SELECT grant on SYSSTAT.COLDIST to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.47", "Restrict Access to SYSSTAT.COLGROUPDIST",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSSTAT' AND TABNAME = 'COLGROUPDIST' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for "
                  "SYSSTAT views. Therefore, it is strongly recommended to "
                  "explicitly REVOKE the SELECT privilege on the "
                  "SYSSTAT.COLGROUPDIST view from PUBLIC to reduce risk to the "
                  "organization's data.",
        remediation="REVOKE SELECT ON SYSSTAT.COLGROUPDIST FROM PUBLIC",
        expected="No SELECT grant on SYSSTAT.COLGROUPDIST to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.2.48", "Restrict Access to SYSSTAT.COLUMNS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSSTAT' AND TABNAME = 'COLUMNS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.2 Secure the Database Catalog Views",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for "
                  "SYSSTAT views. Therefore, it is strongly recommended to "
                  "explicitly REVOKE the SELECT privilege on the SYSSTAT.COLUMNS "
                  "view from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSSTAT.COLUMNS FROM PUBLIC",
        expected="No SELECT grant on SYSSTAT.COLUMNS to PUBLIC",
        severity=Severity.MEDIUM),
]
