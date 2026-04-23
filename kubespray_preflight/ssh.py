"""Thin Paramiko wrapper used by the optional target_os check."""

from __future__ import annotations

from typing import Any

import paramiko


class SSHSession:
    def __init__(
        self,
        host: str,
        user: str,
        key_filename: str | None = None,
        password: str | None = None,
        port: int = 22,
        bastion: dict[str, Any] | None = None,
    ) -> None:
        self.host = host
        self.user = user
        self.key_filename = key_filename
        self.password = password
        self.port = port
        self.bastion = bastion
        self._client: paramiko.SSHClient | None = None
        self._bastion_client: paramiko.SSHClient | None = None

    def __enter__(self) -> "SSHSession":
        sock = None
        if self.bastion:
            self._bastion_client = paramiko.SSHClient()
            self._bastion_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            self._bastion_client.connect(
                hostname=self.bastion["host"],
                username=self.bastion["user"],
                key_filename=self.bastion.get("key"),
                password=self.bastion.get("password"),
                port=int(self.bastion.get("port", 22)),
                timeout=15,
                allow_agent=False,
                look_for_keys=False,
            )
            transport = self._bastion_client.get_transport()
            assert transport is not None
            sock = transport.open_channel(
                "direct-tcpip",
                (self.host, self.port),
                ("127.0.0.1", 0),
            )

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(
            hostname=self.host,
            username=self.user,
            key_filename=self.key_filename,
            password=self.password,
            port=self.port,
            timeout=15,
            sock=sock,
            allow_agent=False,
            look_for_keys=False,
        )
        self._client = client
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._client:
            self._client.close()
        if self._bastion_client:
            self._bastion_client.close()

    def run(self, cmd: str, timeout: int = 15) -> tuple[int, str, str]:
        assert self._client is not None
        stdin, stdout, stderr = self._client.exec_command(cmd, timeout=timeout)
        out = stdout.read().decode("utf-8", errors="replace")
        err = stderr.read().decode("utf-8", errors="replace")
        rc = stdout.channel.recv_exit_status()
        return rc, out, err
