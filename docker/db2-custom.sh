#!/bin/bash
# Run by the IBM Db2 container (/var/custom hook) as root, once the instance and
# database have been set up. Two jobs:
#   1. Start sshd so the CIS host benchmark can reach this Db2 host (dev only).
#   2. Optionally diverge the instance's security posture so the two demo
#      endpoints produce contrasting CIS reports.
#
# Controlled by env vars (see docker/env/*.env):
#   SSH_ROOT_PASSWORD   password for root over SSH (default: db2cis-dev)
#   CIS_HARDEN          "true" => apply CIS-aligned settings (mostly passes)
#   CIS_CREATE_SAMPLE   "true" => create the SAMPLE database (a CIS finding)
set -uo pipefail

INST="${DB2INSTANCE:-db2inst1}"
DB="${DBNAME:-TESTDB}"
SSH_PW="${SSH_ROOT_PASSWORD:-db2cis-dev}"

echo "[db2-custom] configuring sshd"
ssh-keygen -A 2>/dev/null || true
# Dev convenience: allow password login for root and the instance owner. This is
# intentionally permissive -- it is the scanner's *target*, not the scanner.
sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
echo "root:${SSH_PW}" | chpasswd
echo "${INST}:${DB2INST1_PASSWORD:-${SSH_PW}}" | chpasswd 2>/dev/null || true
/usr/sbin/sshd && echo "[db2-custom] sshd started on :22"

if [ "${CIS_CREATE_SAMPLE:-false}" = "true" ]; then
  echo "[db2-custom] creating SAMPLE database (deliberate CIS finding)"
  su - "${INST}" -c "db2sampl" || true
fi

if [ "${CIS_HARDEN:-false}" = "true" ]; then
  echo "[db2-custom] applying CIS-aligned hardening to instance ${INST}/${DB}"
  su - "${INST}" -c "db2 update dbm cfg using AUTHENTICATION SERVER_ENCRYPT SRVCON_AUTH SERVER_ENCRYPT" || true
  su - "${INST}" -c "db2 update dbm cfg using FED_NOAUTH NO CATALOG_NOAUTH NO" || true
  su - "${INST}" -c "db2 update dbm cfg using TRUST_ALLCLNTS NO TRUST_CLNTAUTH SERVER" || true
  su - "${INST}" -c "db2 update dbm cfg using DISCOVER DISABLE DISCOVER_INST DISABLE" || true
  su - "${INST}" -c "db2 update dbm cfg using DIAGLEVEL 3 KEEPFENCED NO" || true
  su - "${INST}" -c "db2set DB2COMM=TCPIP" || true
  su - "${INST}" -c "db2 connect to ${DB}; db2 update db cfg for ${DB} using AUDIT_BUF_SZ 1024; db2 connect reset" || true
  # tighten the filesystem permissions the host benchmark inspects
  HOME_DIR="$(eval echo "~${INST}")"
  chmod o-w "${HOME_DIR}" 2>/dev/null || true
  chmod go-w "${HOME_DIR}/sqllib" 2>/dev/null || true
  chmod o-w "${HOME_DIR}/sqllib/db2profile" 2>/dev/null || true
  chmod o-rwx "${HOME_DIR}/sqllib/db2dump" 2>/dev/null || true
  su - "${INST}" -c "db2stop force" || true
  su - "${INST}" -c "db2start" || true
fi

echo "[db2-custom] done"
