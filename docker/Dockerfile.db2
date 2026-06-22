# Real IBM Db2 (community edition) + OpenSSH so the CIS *host* checks can reach
# the Db2 host the same way they will in production.
#
# The base image initialises the instance/database via its own entrypoint. We do
# NOT override that entrypoint; instead we drop a script into /var/custom, which
# the Db2 image runs (as root) once setup completes -- the documented, version-
# stable extension point. That script starts sshd and optionally hardens the
# instance so different endpoints produce different CIS results.
ARG DB2_TAG=11.5.9.0
FROM icr.io/db2_community/db2:${DB2_TAG}

# Base image is RHEL 8 UBI-based, but it also ships a CentOS Stream 8 repo
# (/etc/yum.repos.d/centos.repo). CentOS Stream 8 is EOL and its
# mirrorlist.centos.org host has been decommissioned, so any dnf/yum call now
# fails refreshing that repo's metadata ("Could not resolve host:
# mirrorlist.centos.org"). openssh ships preinstalled and is also available from
# the maintained UBI repos, so we delete the dead CentOS repo and (re)install
# openssh from UBI -- the decommissioned mirror is never contacted.
RUN rm -f /etc/yum.repos.d/centos.repo \
    && dnf install -y openssh-server openssh-clients \
    && ssh-keygen -A \
    && mkdir -p /var/run/sshd \
    && dnf clean all

COPY docker/db2-custom.sh /var/custom/db2-custom.sh
RUN chmod +x /var/custom/db2-custom.sh

EXPOSE 22 50000
