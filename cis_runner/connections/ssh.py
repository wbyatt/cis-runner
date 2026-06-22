"""SSH-backed :class:`HostConnection` using paramiko.

paramiko is imported lazily inside :meth:`SSHConnection.open` so the rest of the
package imports without the dependency installed (it is only needed when a scan
actually opens an SSH connection).
"""

from __future__ import annotations

from typing import Optional

from .base import CommandResult, HostConnection


class SSHConnection(HostConnection):
    def __init__(self, host: str, *, port: int = 22, username: str = "root",
                 password: Optional[str] = None, key_filename: Optional[str] = None,
                 timeout: float = 30.0) -> None:
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.key_filename = key_filename
        self.timeout = timeout
        self._client = None

    def open(self) -> None:
        import paramiko  # lazy: only needed for live runs

        client = paramiko.SSHClient()
        # Dev/lab targets are ephemeral; auto-add their host keys. In a hardened
        # deployment you would pin known_hosts instead.
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(
            hostname=self.host,
            port=self.port,
            username=self.username,
            password=self.password,
            key_filename=self.key_filename,
            timeout=self.timeout,
            banner_timeout=self.timeout,
            auth_timeout=self.timeout,
            look_for_keys=self.key_filename is None and self.password is None,
            allow_agent=self.password is None,
        )
        self._client = client

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def run(self, command: str, *, timeout: float = 30.0) -> CommandResult:
        if self._client is None:
            raise RuntimeError("SSHConnection.run() called before open()")
        stdin, stdout, stderr = self._client.exec_command(command, timeout=timeout)
        stdin.close()
        out = stdout.read().decode("utf-8", "replace")
        err = stderr.read().decode("utf-8", "replace")
        exit_code = stdout.channel.recv_exit_status()
        return CommandResult(command=command, exit_code=exit_code, stdout=out, stderr=err)
