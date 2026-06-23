"""CIS IBM DB2 v11 -- section 4.3: Secure the Database Catalog Tables.

The 46 SYSIBM base-table access recommendations (CIS 4.3.1-4.3.46) underlying the
SYSCAT views of section 4.2. Same "no rows" shape over SYSCAT.TABAUTH. This list
is composed into DB2_V11_DATABASE_CHECKS by db2_v11_database_checks.py.
"""

from __future__ import annotations

from ..models import Severity
from .base import Check
from .helpers import sql_no_rows_check

DB2_V11_DATABASE_CHECKS_4_3: list[Check] = [
    # --- 4.3 Secure the Database Catalog Tables (CIS 4.3.1-4.3.46) ------- #
    # The SYSIBM base tables behind the SYSCAT views (section 4.2). Same
    # shape: a SYSCAT.TABAUTH row for GRANTEE='PUBLIC' is a violation; pass =
    # zero rows. NOTE: 4.3.46 targets SYSIBM.SYSXSROBJECTAUTH (per its title,
    # description and the 4.2.45 parallel); the CIS PDF's audit/remediation
    # text for it mis-references SYSIBMADM.AUTHORIZATIONIDS.
    sql_no_rows_check(
        "4.3.1", "Restrict Access to SYSIBM.SYSAUDITPOLICIES",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSAUDITPOLICIES' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="This table contains sensitive information about the auditing "
                  "security for this database. Access to the audit policies may "
                  "aid attackers in avoiding detection.",
        remediation="REVOKE SELECT ON SYSIBM.SYSAUDITPOLICIES FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSAUDITPOLICIES to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.2", "Restrict Access to SYSIBM.SYSAUDITUSE",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSAUDITUSE' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="This table contains sensitive information about the types of "
                  "objects being audited. Access to the audit policy may aid "
                  "attackers in avoiding detection.",
        remediation="REVOKE SELECT ON SYSIBM.SYSAUDITUSE FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSAUDITUSE to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.3", "Restrict Access to SYSIBM.SYSCOLAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSCOLAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="This table contains the column privileges granted to the "
                  "user, group, or role in the database and may be used as an "
                  "attack vector.",
        remediation="REVOKE SELECT ON SYSIBM.SYSCOLAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSCOLAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.4", "Restrict Access to SYSIBM.SYSCOLDIST",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSCOLDIST' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSIBM "
                  "tables. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSIBM.SYSCOLDIST table "
                  "from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSIBM.SYSCOLDIST FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSCOLDIST to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.5", "Restrict Access to SYSIBM.SYSCOLGROUPDIST",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSCOLGROUPDIST' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSIBM "
                  "tables. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSIBM.SYSCOLGROUPDIST "
                  "table from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSIBM.SYSCOLGROUPDIST FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSCOLGROUPDIST to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.6", "Restrict Access to SYSIBM.SYSCOLUMNS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSCOLUMNS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSIBM "
                  "tables. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSIBM.SYSCOLUMNS table "
                  "from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSIBM.SYSCOLUMNS FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSCOLUMNS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.7", "Restrict Access to SYSIBM.SYSCONTEXTATTRIBUTES",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSCONTEXTATTRIBUTES' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSIBM "
                  "tables. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the "
                  "SYSIBM.SYSCONTEXTATTRIBUTES table from PUBLIC to reduce risk "
                  "to the organization's data.",
        remediation="REVOKE SELECT ON SYSIBM.SYSCONTEXTATTRIBUTES FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSCONTEXTATTRIBUTES to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.8", "Restrict Access to SYSIBM.SYSCONTEXTS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSCONTEXTS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSIBM "
                  "tables. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSIBM.SYSCONTEXTS table "
                  "from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSIBM.SYSCONTEXTS FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSCONTEXTS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.9", "Restrict Access to SYSIBM.SYSCONTROLDEPENDENCIES",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSCONTROLDEPENDENCIES' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSIBM "
                  "tables. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the "
                  "SYSIBM.SYSCONTROLDEPENDENCIES table from PUBLIC to reduce "
                  "risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSIBM.SYSCONTROLDEPENDENCIES FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSCONTROLDEPENDENCIES to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.10", "Restrict Access to SYSIBM.SYSCONTROLS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSCONTROLS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSIBM "
                  "tables. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSIBM.SYSCONTROLS table "
                  "from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSIBM.SYSCONTROLS FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSCONTROLS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.11", "Restrict Access to SYSIBM.SYSDBAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSDBAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="This table contains all the grants in the database and may be "
                  "used as an attack vector.",
        remediation="REVOKE SELECT ON SYSIBM.SYSDBAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSDBAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.12", "Restrict Access to SYSIBM.SYSEVENTS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSEVENTS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="The types of events that the database is monitoring should "
                  "not be made readily available to the public.",
        remediation="REVOKE SELECT ON SYSIBM.SYSEVENTS FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSEVENTS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.13", "Restrict Access to SYSIBM.SYSEVENTTABLES",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSEVENTTABLES' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="PUBLIC should not have access to see the target name of the "
                  "event monitoring table.",
        remediation="REVOKE SELECT ON SYSIBM.SYSEVENTTABLES FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSEVENTTABLES to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.14", "Restrict Access to SYSIBM.SYSEXTTAB",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSEXTTAB' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSIBM "
                  "tables. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSIBM.SYSEXTTAB table "
                  "from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSIBM.SYSEXTTAB FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSEXTTAB to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.15", "Restrict Access to SYSIBM.SYSINDEXAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSINDEXAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="The list of all users with access to an index should not be "
                  "exposed to the public.",
        remediation="REVOKE SELECT ON SYSIBM.SYSINDEXAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSINDEXAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.16", "Restrict Access to SYSIBM.SYSMODULEAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSMODULEAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSIBM "
                  "tables. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSIBM.SYSMODULEAUTH table "
                  "from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSIBM.SYSMODULEAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSMODULEAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.17", "Restrict Access to SYSIBM.SYSPASSTHRUAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSPASSTHRUAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="The ability to see which accounts have the pass-through "
                  "privilege could allow an attacker to exploit these accounts "
                  "to access another data source.",
        remediation="REVOKE SELECT ON SYSIBM.SYSPASSTHRUAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSPASSTHRUAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.18", "Restrict Access to SYSIBM.SYSPLANAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSPLANAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="The list of all users with access to a package should not be "
                  "exposed to the public.",
        remediation="REVOKE SELECT ON SYSIBM.SYSPLANAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSPLANAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.19", "Restrict Access to SYSIBM.SYSPLAN",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSPLAN' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="The names of packages created in the database can be used as "
                  "an entry point if a vulnerable package exists.",
        remediation="REVOKE SELECT ON SYSIBM.SYSPLAN FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSPLAN to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.20", "Restrict Access to SYSIBM.SYSROLEAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSROLEAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="PUBLIC should not have access to see the grants of the roles "
                  "because this could be used as a point of exploit.",
        remediation="REVOKE SELECT ON SYSIBM.SYSROLEAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSROLEAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.21", "Restrict Access to SYSIBM.SYSROLES",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSROLES' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="PUBLIC should not have access to see all the roles because "
                  "this could be used as a point of exploit.",
        remediation="REVOKE SELECT ON SYSIBM.SYSROLES FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSROLES to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.22", "Restrict Access to SYSIBM.SYSROUTINEAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSROUTINEAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="PUBLIC should not have access to see all the users because "
                  "this could be used as a point of exploit.",
        remediation="REVOKE SELECT ON SYSIBM.SYSROUTINEAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSROUTINEAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.23", "Restrict Access to SYSIBM.SYSROUTINES",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSROUTINES' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSIBM "
                  "tables. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSIBM.SYSROUTINES table "
                  "from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSIBM.SYSROUTINES FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSROUTINES to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.24", "Restrict Access to SYSIBM.ROUTINES_S",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'ROUTINES_S' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSIBM "
                  "views. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSIBM.ROUTINES_S view "
                  "from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSIBM.ROUTINES_S FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.ROUTINES_S to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.25", "Restrict Access to SYSIBM.SYSSCHEMAAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSSCHEMAAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="PUBLIC should not have access to see all the users because "
                  "this could be used as a point of exploit.",
        remediation="REVOKE SELECT ON SYSIBM.SYSSCHEMAAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSSCHEMAAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.26", "Restrict Access to SYSIBM.SYSSCHEMATA",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSSCHEMATA' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="PUBLIC should not have access to see all the schema names in "
                  "the database because this could be used as a point of "
                  "exploit.",
        remediation="REVOKE SELECT ON SYSIBM.SYSSCHEMATA FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSSCHEMATA to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.27", "Restrict Access to SYSIBM.SYSSECURITYLABELACCESS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSSECURITYLABELACCESS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSIBM "
                  "tables. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the "
                  "SYSIBM.SYSSECURITYLABELACCESS table from PUBLIC to reduce "
                  "risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSIBM.SYSSECURITYLABELACCESS FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSSECURITYLABELACCESS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.28", "Restrict Access to SYSIBM.SYSSECURITYLABELCOMPONENTELEMENTS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSSECURITYLABELCOMPONENTELEMENTS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSIBM "
                  "tables. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the "
                  "SYSIBM.SYSSECURITYLABELCOMPONENTELEMENTS table from PUBLIC to "
                  "reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSIBM.SYSSECURITYLABELCOMPONENTELEMENTS FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSSECURITYLABELCOMPONENTELEMENTS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.29", "Restrict Access to SYSIBM.SYSSECURITYLABELCOMPONENTS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSSECURITYLABELCOMPONENTS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSIBM "
                  "tables. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the "
                  "SYSIBM.SYSSECURITYLABELCOMPONENTS table from PUBLIC to reduce "
                  "risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSIBM.SYSSECURITYLABELCOMPONENTS FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSSECURITYLABELCOMPONENTS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.30", "Restrict Access to SYSIBM.SYSSECURITYLABELS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSSECURITYLABELS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSIBM "
                  "tables. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSIBM.SYSSECURITYLABELS "
                  "table from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSIBM.SYSSECURITYLABELS FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSSECURITYLABELS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.31", "Restrict Access to SYSIBM.SYSSECURITYPOLICIES",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSSECURITYPOLICIES' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="PUBLIC should not be able to view all the database security "
                  "policies.",
        remediation="REVOKE SELECT ON SYSIBM.SYSSECURITYPOLICIES FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSSECURITYPOLICIES to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.32", "Restrict Access to SYSIBM.SYSSECURITYPOLICYCOMPONENTRULES",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSSECURITYPOLICYCOMPONENTRULES' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSIBM "
                  "tables. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the "
                  "SYSIBM.SYSSECURITYPOLICYCOMPONENTRULES table from PUBLIC to "
                  "reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSIBM.SYSSECURITYPOLICYCOMPONENTRULES FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSSECURITYPOLICYCOMPONENTRULES to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.33", "Restrict Access to SYSIBM.SYSSECURITYPOLICYEXEMPTIONS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSSECURITYPOLICYEXEMPTIONS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="PUBLIC should not be able to view all the exemptions to the "
                  "database security policies.",
        remediation="REVOKE SELECT ON SYSIBM.SYSSECURITYPOLICYEXEMPTIONS FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSSECURITYPOLICYEXEMPTIONS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.34", "Restrict Access to SYSIBM.SYSSERVEROPTIONS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSSERVEROPTIONS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSIBM "
                  "tables. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSIBM.SYSSERVEROPTIONS "
                  "table from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSIBM.SYSSERVEROPTIONS FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSSERVEROPTIONS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.35", "Restrict Access to SYSIBM.SYSSEQUENCEAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSSEQUENCEAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="PUBLIC should not have access to see all the granted access "
                  "of a sequence in the database because this could be used as a "
                  "point of exploit.",
        remediation="REVOKE SELECT ON SYSIBM.SYSSEQUENCEAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSSEQUENCEAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.36", "Restrict Access to SYSIBM.SYSSTATEMENTTEXTS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSSTATEMENTTEXTS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSIBM "
                  "tables. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSIBM.SYSSTATEMENTTEXTS "
                  "table from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSIBM.SYSSTATEMENTTEXTS FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSSTATEMENTTEXTS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.37", "Restrict Access to SYSIBM.SYSSTMT",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSSTMT' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="PUBLIC should not have access to the SQL statements of a "
                  "database package. This could lead to an exploit.",
        remediation="REVOKE SELECT ON SYSIBM.SYSSTMT FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSSTMT to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.38", "Restrict Access to SYSIBM.SYSSURROGATEAUTHIDS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSSURROGATEAUTHIDS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="PUBLIC should not be able to view the names of all the "
                  "surrogate accounts with SETSESSIONUSER privilege.",
        remediation="REVOKE SELECT ON SYSIBM.SYSSURROGATEAUTHIDS FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSSURROGATEAUTHIDS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.39", "Restrict Access to SYSIBM.SYSTABAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSTABAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="PUBLIC should not have access to the grants of views and "
                  "tables in a database. This could lead to an exploit.",
        remediation="REVOKE SELECT ON SYSIBM.SYSTABAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSTABAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.40", "Restrict Access to SYSIBM.SYSTBSPACEAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSTBSPACEAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="PUBLIC should not have access to the grants of the "
                  "tablespaces in a database. This could lead to an exploit.",
        remediation="REVOKE SELECT ON SYSIBM.SYSTBSPACEAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSTBSPACEAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.41", "Restrict Access to SYSIBM.SYSUSEROPTIONS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSUSEROPTIONS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSIBM "
                  "tables. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSIBM.SYSUSEROPTIONS "
                  "table from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSIBM.SYSUSEROPTIONS FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSUSEROPTIONS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.42", "Restrict Access to SYSIBM.SYSVARIABLEAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSVARIABLEAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSIBM "
                  "tables. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSIBM.SYSVARIABLEAUTH "
                  "view from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSIBM.SYSVARIABLEAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSVARIABLEAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.43", "Restrict Access to SYSIBM.SYSVARIABLES",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSVARIABLES' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSIBM "
                  "tables. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSIBM.SYSVARIABLES table "
                  "from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSIBM.SYSVARIABLES FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSVARIABLES to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.44", "Restrict Access to SYSIBM.SYSWORKLOADAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSWORKLOADAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSIBM "
                  "tables. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSIBM.SYSWORKLOADAUTH "
                  "from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSIBM.SYSWORKLOADAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSWORKLOADAUTH to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.45", "Restrict Access to SYSIBM.SYSWRAPOPTIONS",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSWRAPOPTIONS' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSIBM "
                  "tables. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSIBM.SYSWRAPOPTIONS "
                  "table from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSIBM.SYSWRAPOPTIONS FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSWRAPOPTIONS to PUBLIC",
        severity=Severity.MEDIUM),

    sql_no_rows_check(
        "4.3.46", "Restrict Access to SYSIBM.SYSXSROBJECTAUTH",
        "SELECT GRANTEE FROM SYSCAT.TABAUTH "
        "WHERE TABSCHEMA = 'SYSIBM' AND TABNAME = 'SYSXSROBJECTAUTH' "
        "AND GRANTEE = 'PUBLIC'",
        section="4.3 Secure the Database Catalog Tables",
        rationale="Any databases created without the RESTRICT option "
                  "automatically GRANT the SELECT privilege to PUBLIC for SYSIBM "
                  "tables. Therefore, it is strongly recommended to explicitly "
                  "REVOKE the SELECT privilege on the SYSIBM.SYSXSROBJECTAUTH "
                  "table from PUBLIC to reduce risk to the organization's data.",
        remediation="REVOKE SELECT ON SYSIBM.SYSXSROBJECTAUTH FROM PUBLIC",
        expected="No SELECT grant on SYSIBM.SYSXSROBJECTAUTH to PUBLIC",
        severity=Severity.MEDIUM),
]
