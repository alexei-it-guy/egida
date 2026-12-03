import base64
import hashlib
from collections.abc import Callable
from pathlib import Path

import paramiko

from egida.core.exceptions import HostKeyValidationError, TargetConnectionError
from egida.execution.base import ExecutionResult, Executor

DEFAULT_KNOWN_HOSTS = Path.home() / ".ssh" / "known_hosts"
KEEPALIVE_SECONDS = 30


def parse_proxy_jump(value: str) -> tuple[str, str, int]:
    """Parse one USER@HOST[:PORT] jump target without invoking a shell."""
    if "@" not in value:
        raise ValueError("proxy_jump must use USER@HOST[:PORT] syntax")
    user, host_port = value.split("@", 1)
    if not user or not host_port:
        raise ValueError("proxy_jump must use USER@HOST[:PORT] syntax")
    host, separator, port_text = host_port.rpartition(":")
    if separator:
        if not host or not port_text.isdigit():
            raise ValueError("proxy_jump port must be numeric")
        port = int(port_text)
        if not 1 <= port <= 65535:
            raise ValueError("proxy_jump port must be between 1 and 65535")
    else:
        host = host_port
        port = 22
    return user, host, port


def fingerprint(key: paramiko.PKey) -> str:
    digest = base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
    return f"{key.get_name()} SHA256:{digest}"


class SSHExecutor(Executor):
    """Run trusted read-only commands on a host whose key is already known.

    Unknown hosts and changed host keys are always rejected. Agent forwarding is never
    requested. Connection problems raise :class:`TargetConnectionError`; problems while
    running a command are returned as ``transport_error`` so the engine reports ERROR.
    """

    remote = True

    def __init__(
        self,
        host: str,
        user: str,
        port: int = 22,
        known_hosts: str | None = None,
        key_filename: str | None = None,
        timeout: float = 10.0,
        allow_agent: bool = True,
        proxy_jump: str | None = None,
        client_factory: Callable[[], paramiko.SSHClient] = paramiko.SSHClient,
    ) -> None:
        if not known_hosts or not Path(known_hosts).is_file():
            raise HostKeyValidationError("an existing known_hosts file is required")
        self.host = host
        self.client = client_factory()
        self._jump_client: paramiko.SSHClient | None = None
        try:
            self.client.load_host_keys(known_hosts)
        except (
            OSError,
            UnicodeDecodeError,
            paramiko.SSHException,
            paramiko.hostkeys.InvalidHostKey,
        ) as exc:
            raise HostKeyValidationError(
                f"known_hosts file {known_hosts} could not be read: {type(exc).__name__}"
            ) from exc
        self.client.set_missing_host_key_policy(paramiko.RejectPolicy())
        proxy_socket = None
        if proxy_jump:
            try:
                jump_user, jump_host, jump_port = parse_proxy_jump(proxy_jump)
            except ValueError as exc:
                raise HostKeyValidationError(str(exc)) from exc
            jump_client = paramiko.SSHClient()
            jump_client.load_host_keys(known_hosts)
            jump_client.set_missing_host_key_policy(paramiko.RejectPolicy())
            try:
                jump_client.connect(
                    hostname=jump_host,
                    username=jump_user,
                    port=jump_port,
                    key_filename=key_filename,
                    allow_agent=allow_agent,
                    look_for_keys=key_filename is None,
                    timeout=timeout,
                    banner_timeout=timeout,
                    auth_timeout=timeout,
                )
                jump_transport = jump_client.get_transport()
                if jump_transport is None:
                    raise TargetConnectionError(
                        f"SSH transport to jump host {jump_host} is unavailable"
                    )
                proxy_socket = jump_transport.open_channel(
                    "direct-tcpip", (host, port), ("127.0.0.1", 0)
                )
                self._jump_client = jump_client
            except paramiko.BadHostKeyException as exc:
                jump_client.close()
                raise HostKeyValidationError(
                    f"host key for jump host {jump_host} does not match known_hosts"
                ) from exc
            except paramiko.AuthenticationException as exc:
                jump_client.close()
                raise TargetConnectionError(
                    f"authentication to {jump_user}@{jump_host} failed"
                ) from exc
            except paramiko.SSHException as exc:
                jump_client.close()
                raise TargetConnectionError(
                    f"could not reach {host} through jump host {jump_host}: {exc}"
                ) from exc
            except (OSError, EOFError) as exc:
                jump_client.close()
                raise TargetConnectionError(
                    f"could not open channel to {host} through jump host {jump_host}: {exc}"
                ) from exc
        try:
            self.client.connect(
                hostname=host,
                username=user,
                port=port,
                key_filename=key_filename,
                allow_agent=allow_agent,
                look_for_keys=key_filename is None,
                timeout=timeout,
                banner_timeout=timeout,
                auth_timeout=timeout,
                sock=proxy_socket,
            )
        except paramiko.BadHostKeyException as exc:
            self.client.close()
            if self._jump_client is not None:
                self._jump_client.close()
            raise HostKeyValidationError(
                f"host key for {host} does not match known_hosts; possible MITM, aborting"
            ) from exc
        except paramiko.AuthenticationException as exc:
            self.client.close()
            if self._jump_client is not None:
                self._jump_client.close()
            raise TargetConnectionError(f"authentication to {user}@{host} failed") from exc
        except paramiko.SSHException as exc:
            self.client.close()
            if self._jump_client is not None:
                self._jump_client.close()
            if "known_hosts" in str(exc):
                raise HostKeyValidationError(
                    f"{host} is not in known_hosts; verify its key and add it first"
                ) from exc
            raise TargetConnectionError(f"SSH negotiation with {host} failed: {exc}") from exc
        except (OSError, EOFError) as exc:
            self.client.close()
            if self._jump_client is not None:
                self._jump_client.close()
            raise TargetConnectionError(f"could not connect to {host}:{port}: {exc}") from exc
        transport = self.client.get_transport()
        if transport is None:
            raise TargetConnectionError(f"SSH transport to {host} is unavailable")
        transport.set_keepalive(KEEPALIVE_SECONDS)
        self.host_key_fingerprint = fingerprint(transport.get_remote_server_key())

    def run(
        self, command: str, *, timeout: float = 10.0, stdin: str | None = None
    ) -> ExecutionResult:
        channel: paramiko.Channel | None = None
        try:
            remote_stdin, stdout, stderr = self.client.exec_command(command, timeout=timeout)
            channel = stdout.channel
            if stdin is not None:
                remote_stdin.write(stdin)
                remote_stdin.flush()
            channel.shutdown_write()
            remote_stdin.close()
            out = stdout.read().decode(errors="replace")
            err = stderr.read().decode(errors="replace")
            code = channel.recv_exit_status()
        except TimeoutError:
            if channel is not None:
                channel.close()
            return ExecutionResult(command=command, stderr="command timed out", timed_out=True)
        except (paramiko.SSHException, OSError, EOFError) as exc:
            if channel is not None:
                channel.close()
            return ExecutionResult(
                command=command, transport_error=f"SSH channel error: {type(exc).__name__}"
            )
        if code < 0:
            return ExecutionResult(
                command=command,
                stdout=out,
                stderr=err,
                transport_error="SSH channel closed without exit status",
            )
        return ExecutionResult(command=command, stdout=out, stderr=err, return_code=code)

    def close(self) -> None:
        self.client.close()
        if self._jump_client is not None:
            self._jump_client.close()
