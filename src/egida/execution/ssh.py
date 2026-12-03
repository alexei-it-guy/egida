"""SSH execution through AsyncSSH.

One connection carries every command of an audit; AsyncSSH opens a new channel per
command, so several commands can run at once over the same session.
"""

import warnings
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

with warnings.catch_warnings():
    # cryptography warns about DSA support at import time; EGIDA never offers DSA keys.
    warnings.simplefilter("ignore")
    import asyncssh

from egida.core.exceptions import HostKeyValidationError, TargetConnectionError
from egida.execution.base import ExecutionResult, Executor

DEFAULT_KNOWN_HOSTS = Path.home() / ".ssh" / "known_hosts"
KEEPALIVE_SECONDS = 30

Connector = Callable[..., Awaitable[Any]]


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


def fingerprint(key: Any) -> str:
    """``<algorithm> SHA256:<digest>``, the format recorded in reports."""
    return f"{key.get_algorithm()} {key.get_fingerprint('sha256')}"


def validate_known_hosts(path: str) -> None:
    """Reject an unreadable or corrupt known_hosts file instead of silently skipping lines.

    AsyncSSH ignores lines it cannot parse, which could hide a damaged trust store.
    """
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise HostKeyValidationError(
            f"known_hosts file {path} could not be read: {type(exc).__name__}"
        ) from exc
    for number, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        if fields[0].startswith("@"):
            fields = fields[1:]
        if len(fields) < 3:
            raise HostKeyValidationError(
                f"known_hosts file {path} could not be read: malformed line {number}"
            )
        try:
            asyncssh.import_public_key(f"{fields[1]} {fields[2]}")
        except (asyncssh.KeyImportError, ValueError) as exc:
            raise HostKeyValidationError(
                f"known_hosts file {path} could not be read: invalid key on line {number}"
            ) from exc


def _connection_options(
    *,
    user: str,
    port: int,
    known_hosts: str,
    key_filename: str | None,
    timeout: float,
    allow_agent: bool,
) -> dict[str, Any]:
    options: dict[str, Any] = {
        "username": user,
        "port": port,
        "known_hosts": known_hosts,
        "connect_timeout": timeout,
        "login_timeout": timeout,
        "keepalive_interval": KEEPALIVE_SECONDS,
        "agent_forwarding": False,
        # ~/.ssh/config import is an explicit, later feature; keep connections predictable.
        "config": [],
    }
    if key_filename:
        options["client_keys"] = [key_filename]
    if not allow_agent:
        options["agent_path"] = None
    return options


def _translate(exc: BaseException, user: str, host: str, port: int, via: str = "") -> Exception:
    """Map AsyncSSH and socket errors to EGIDA errors with an actionable message."""
    if isinstance(exc, asyncssh.HostKeyNotVerifiable):
        return HostKeyValidationError(
            f"host key for {host}{via} is unknown or does not match known_hosts; "
            "verify it and add it first (possible MITM if it changed)"
        )
    if isinstance(exc, asyncssh.PermissionDenied):
        return TargetConnectionError(f"authentication to {user}@{host}{via} failed")
    if isinstance(exc, TimeoutError):
        return TargetConnectionError(f"connection to {host}:{port}{via} timed out")
    if isinstance(exc, asyncssh.Error):
        return TargetConnectionError(f"SSH negotiation with {host}{via} failed: {exc.reason}")
    return TargetConnectionError(f"could not connect to {host}:{port}{via}: {exc}")


class SSHExecutor(Executor):
    """Run commands on a host whose key is already known.

    Unknown hosts and changed host keys are always rejected and agent forwarding is never
    requested. Connection problems raise :class:`TargetConnectionError`; problems while
    running a command are returned as ``transport_error`` so the engine reports ERROR.
    Create instances with :meth:`connect`.
    """

    remote = True

    def __init__(self, host: str, connection: Any, jump: Any | None = None) -> None:
        self.host = host
        self.connection = connection
        self._jump = jump
        self.host_key_fingerprint = fingerprint(connection.get_server_host_key())

    @classmethod
    async def connect(
        cls,
        host: str,
        user: str,
        port: int = 22,
        known_hosts: str | None = None,
        key_filename: str | None = None,
        timeout: float = 10.0,
        allow_agent: bool = True,
        proxy_jump: str | None = None,
        connector: Connector | None = None,
    ) -> "SSHExecutor":
        if not known_hosts or not Path(known_hosts).is_file():
            raise HostKeyValidationError("an existing known_hosts file is required")
        validate_known_hosts(known_hosts)
        connect_with = connector or asyncssh.connect
        jump = None
        if proxy_jump:
            try:
                jump_user, jump_host, jump_port = parse_proxy_jump(proxy_jump)
            except ValueError as exc:
                raise HostKeyValidationError(str(exc)) from exc
            try:
                jump = await connect_with(
                    jump_host,
                    **_connection_options(
                        user=jump_user,
                        port=jump_port,
                        known_hosts=known_hosts,
                        key_filename=key_filename,
                        timeout=timeout,
                        allow_agent=allow_agent,
                    ),
                )
            except (asyncssh.Error, OSError, TimeoutError) as exc:
                raise _translate(exc, jump_user, jump_host, jump_port, " (jump host)") from exc
        options = _connection_options(
            user=user,
            port=port,
            known_hosts=known_hosts,
            key_filename=key_filename,
            timeout=timeout,
            allow_agent=allow_agent,
        )
        if jump is not None:
            options["tunnel"] = jump
        try:
            connection = await connect_with(host, **options)
        except (asyncssh.Error, OSError, TimeoutError) as exc:
            if jump is not None:
                jump.close()
            via = f" via {proxy_jump}" if proxy_jump else ""
            raise _translate(exc, user, host, port, via) from exc
        return cls(host, connection, jump)

    async def run(
        self, command: str, *, timeout: float = 10.0, stdin: str | None = None
    ) -> ExecutionResult:
        try:
            if stdin is None:
                completed = await self.connection.run(
                    command, check=False, timeout=timeout, stdin=asyncssh.DEVNULL
                )
            else:
                completed = await self.connection.run(
                    command, check=False, timeout=timeout, input=stdin
                )
        except (asyncssh.TimeoutError, TimeoutError):
            return ExecutionResult(command=command, stderr="command timed out", timed_out=True)
        except (asyncssh.Error, OSError, EOFError) as exc:
            return ExecutionResult(
                command=command, transport_error=f"SSH channel error: {type(exc).__name__}"
            )
        out = _text(completed.stdout)
        err = _text(completed.stderr)
        if completed.exit_status is None or completed.exit_status < 0:
            return ExecutionResult(
                command=command,
                stdout=out,
                stderr=err,
                transport_error="SSH channel closed without exit status",
            )
        return ExecutionResult(
            command=command, stdout=out, stderr=err, return_code=completed.exit_status
        )

    async def close(self) -> None:
        self.connection.close()
        await self.connection.wait_closed()
        if self._jump is not None:
            self._jump.close()
            await self._jump.wait_closed()
            self._jump = None


def _text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode(errors="replace")
    return str(value)
