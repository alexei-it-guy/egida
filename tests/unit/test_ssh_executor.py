"""SSHExecutor tests: error mapping with a fake connector, protocol behaviour with a real
in-process AsyncSSH server (no network access needed)."""

import warnings
from pathlib import Path
from typing import Any

import pytest

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    import asyncssh

from egida.core.exceptions import HostKeyValidationError, TargetConnectionError
from egida.execution.ssh import SSHExecutor, parse_proxy_jump


class FakeKey:
    def get_algorithm(self) -> str:
        return "ssh-ed25519"

    def get_fingerprint(self, _hash: str) -> str:
        return "SHA256:fake"


class FakeCompleted:
    def __init__(self, stdout: str = "out", stderr: str = "", exit_status: int | None = 0) -> None:
        self.stdout = stdout
        self.stderr = stderr
        self.exit_status = exit_status


class FakeConnection:
    def __init__(self, *, completed: FakeCompleted | None = None, error: Exception | None = None):
        self.completed = completed or FakeCompleted()
        self.error = error
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.closed = False

    def get_server_host_key(self) -> FakeKey:
        return FakeKey()

    async def run(self, command: str, **kwargs: Any) -> FakeCompleted:
        self.calls.append((command, kwargs))
        if self.error:
            raise self.error
        return self.completed

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None


class FakeConnector:
    def __init__(self, *results: FakeConnection | Exception) -> None:
        self.results = list(results)
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def __call__(self, host: str, **options: Any) -> FakeConnection:
        self.calls.append((host, options))
        result = self.results.pop(0)
        if isinstance(result, Exception):
            raise result
        return result


@pytest.fixture
def known_hosts(tmp_path: Path) -> str:
    path = tmp_path / "known_hosts"
    path.write_text("", encoding="utf-8")
    return str(path)


async def _executor(known_hosts: str, connector: FakeConnector, **kwargs: Any) -> SSHExecutor:
    return await SSHExecutor.connect(
        "web01", "auditor", known_hosts=known_hosts, connector=connector, **kwargs
    )


async def test_unknown_or_changed_host_key_is_rejected(known_hosts: str) -> None:
    connector = FakeConnector(asyncssh.HostKeyNotVerifiable("Host key is not trusted"))
    with pytest.raises(HostKeyValidationError, match="unknown or does not match"):
        await _executor(known_hosts, connector)


async def test_authentication_failure_is_connection_error(known_hosts: str) -> None:
    connector = FakeConnector(asyncssh.PermissionDenied("denied"))
    with pytest.raises(TargetConnectionError, match="authentication"):
        await _executor(known_hosts, connector)


async def test_network_failure_is_connection_error(known_hosts: str) -> None:
    with pytest.raises(TargetConnectionError, match="could not connect"):
        await _executor(known_hosts, FakeConnector(OSError("unreachable")))


async def test_timeout_is_connection_error(known_hosts: str) -> None:
    with pytest.raises(TargetConnectionError, match="timed out"):
        await _executor(known_hosts, FakeConnector(TimeoutError()))


async def test_connection_options_are_strict(known_hosts: str) -> None:
    connector = FakeConnector(FakeConnection())
    executor = await _executor(known_hosts, connector, allow_agent=False, key_filename="/k")
    _host, options = connector.calls[0]
    assert options["known_hosts"] == known_hosts
    assert options["agent_forwarding"] is False
    assert options["agent_path"] is None
    assert options["client_keys"] == ["/k"]
    assert options["keepalive_interval"] == 30
    assert options["config"] == []
    assert executor.host_key_fingerprint == "ssh-ed25519 SHA256:fake"


async def test_proxy_jump_uses_same_known_hosts_and_tunnel(known_hosts: str) -> None:
    jump, target = FakeConnection(), FakeConnection()
    connector = FakeConnector(jump, target)
    await _executor(known_hosts, connector, proxy_jump="bastion@gw:2222")
    (jump_host, jump_options), (target_host, target_options) = connector.calls
    assert (jump_host, jump_options["username"], jump_options["port"]) == ("gw", "bastion", 2222)
    assert jump_options["known_hosts"] == known_hosts
    assert target_host == "web01"
    assert target_options["tunnel"] is jump


async def test_failed_target_closes_jump_connection(known_hosts: str) -> None:
    jump = FakeConnection()
    connector = FakeConnector(jump, asyncssh.PermissionDenied("denied"))
    with pytest.raises(TargetConnectionError, match="via bastion@gw"):
        await _executor(known_hosts, connector, proxy_jump="bastion@gw")
    assert jump.closed


async def test_command_timeout_is_reported(known_hosts: str) -> None:
    connection = FakeConnection(error=TimeoutError())
    executor = await _executor(known_hosts, FakeConnector(connection))
    assert (await executor.run("uname -r")).timed_out is True


async def test_channel_failure_is_transport_error(known_hosts: str) -> None:
    connection = FakeConnection(error=asyncssh.ChannelOpenError(2, "closed"))
    executor = await _executor(known_hosts, FakeConnector(connection))
    assert (await executor.run("uname -r")).transport_error is not None


async def test_missing_exit_status_is_transport_error(known_hosts: str) -> None:
    connection = FakeConnection(completed=FakeCompleted(exit_status=None))
    executor = await _executor(known_hosts, FakeConnector(connection))
    assert (await executor.run("uname -r")).transport_error is not None


async def test_command_not_found_is_marked_unavailable(known_hosts: str) -> None:
    connection = FakeConnection(completed=FakeCompleted(exit_status=127))
    executor = await _executor(known_hosts, FakeConnector(connection))
    assert (await executor.run("missing-tool")).unavailable is True


async def test_stdin_is_sent_as_input_and_never_in_the_result(known_hosts: str) -> None:
    connection = FakeConnection()
    executor = await _executor(known_hosts, FakeConnector(connection))
    result = await executor.run("sudo -S -p '' -v", stdin="s3cret\n")
    assert connection.calls[0][1]["input"] == "s3cret\n"
    assert "s3cret" not in result.model_dump_json()


async def test_stdin_is_closed_when_there_is_no_data(known_hosts: str) -> None:
    connection = FakeConnection()
    executor = await _executor(known_hosts, FakeConnector(connection))
    await executor.run("uname -r")
    assert connection.calls[0][1]["stdin"] is asyncssh.DEVNULL


def test_corrupt_known_hosts_is_rejected(tmp_path: Path) -> None:
    from egida.execution.ssh import validate_known_hosts

    corrupt = tmp_path / "known_hosts"
    corrupt.write_text("web01 ssh-ed25519 not-base64!\n", encoding="utf-8")
    with pytest.raises(HostKeyValidationError, match="could not be read"):
        validate_known_hosts(str(corrupt))


def test_parse_proxy_jump() -> None:
    assert parse_proxy_jump("bastion@example.org:2222") == ("bastion", "example.org", 2222)


def test_parse_proxy_jump_rejects_invalid_target() -> None:
    with pytest.raises(ValueError, match="USER@HOST"):
        parse_proxy_jump("example.org")


# --- Real protocol tests against an in-process AsyncSSH server -------------------------


class _Server(asyncssh.SSHServer):
    def begin_auth(self, username: str) -> bool:
        return True

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        return username == "auditor" and password == "pw"


async def _handle(process: Any) -> None:
    command = process.command or ""
    if command == "uname -r":
        process.stdout.write("6.1.0-test\n")
        process.exit(0)
    elif command == "read-stdin":
        data = await process.stdin.read()
        process.stdout.write(f"got {len(data)} bytes\n")
        process.exit(0)
    else:
        process.stderr.write(f"{command}: not found\n")
        process.exit(127)


@pytest.fixture
async def ssh_server(tmp_path: Path) -> Any:
    host_key = asyncssh.generate_private_key("ssh-ed25519")
    server = await asyncssh.listen(
        "127.0.0.1",
        0,
        server_host_keys=[host_key],
        server_factory=_Server,
        process_factory=_handle,
    )
    port = server.sockets[0].getsockname()[1]
    known = tmp_path / "known_hosts"
    known.write_text(
        f"[127.0.0.1]:{port} {host_key.export_public_key().decode()}", encoding="utf-8"
    )
    yield port, str(known), host_key
    server.close()
    await server.wait_closed()


async def _real_connect(**options: Any) -> Any:
    return await asyncssh.connect(password="pw", client_keys=None, agent_path=None, **options)


async def test_real_server_runs_commands_and_reports_fingerprint(ssh_server: Any) -> None:
    port, known, host_key = ssh_server

    async def connector(host: str, **options: Any) -> Any:
        options.pop("agent_path", None)
        return await _real_connect(host=host, **options)

    executor = await SSHExecutor.connect(
        "127.0.0.1", "auditor", port=port, known_hosts=known, connector=connector
    )
    try:
        assert executor.host_key_fingerprint == (
            f"ssh-ed25519 {host_key.convert_to_public().get_fingerprint('sha256')}"
        )
        result = await executor.run("uname -r")
        assert (result.return_code, result.stdout) == (0, "6.1.0-test\n")
        piped = await executor.run("read-stdin", stdin="abc\n")
        assert piped.stdout == "got 4 bytes\n"
        empty = await executor.run("read-stdin")
        assert empty.stdout == "got 0 bytes\n"
        assert (await executor.run("nope")).unavailable is True
    finally:
        await executor.close()


async def test_real_server_with_unknown_key_is_rejected(ssh_server: Any, tmp_path: Path) -> None:
    port, _known, _key = ssh_server
    other = tmp_path / "other_known_hosts"
    stranger = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
    other.write_text(f"[127.0.0.1]:{port} {stranger}", encoding="utf-8")

    async def connector(host: str, **options: Any) -> Any:
        options.pop("agent_path", None)
        return await _real_connect(host=host, **options)

    with pytest.raises(HostKeyValidationError):
        await SSHExecutor.connect(
            "127.0.0.1", "auditor", port=port, known_hosts=str(other), connector=connector
        )
