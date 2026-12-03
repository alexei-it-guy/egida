from pathlib import Path
from typing import Any

import paramiko
import pytest

from egida.core.exceptions import HostKeyValidationError, TargetConnectionError
from egida.execution.ssh import SSHExecutor, parse_proxy_jump


class FakeKey:
    def asbytes(self) -> bytes:
        return b"host-key"

    def get_name(self) -> str:
        return "ssh-ed25519"


class FakeTransport:
    keepalive: int | None = None

    def set_keepalive(self, seconds: int) -> None:
        self.keepalive = seconds

    def get_remote_server_key(self) -> FakeKey:
        return FakeKey()


class FakeChannel:
    def __init__(self, code: int) -> None:
        self.code = code
        self.closed = False
        self.write_shutdown = False

    def shutdown_write(self) -> None:
        self.write_shutdown = True

    def recv_exit_status(self) -> int:
        return self.code

    def close(self) -> None:
        self.closed = True


class FakeStream:
    def __init__(self, data: bytes, channel: FakeChannel, error: Exception | None = None) -> None:
        self.data = data
        self.channel = channel
        self.error = error
        self.written = ""

    def write(self, data: str) -> None:
        self.written += data

    def flush(self) -> None:
        pass

    def read(self) -> bytes:
        if self.error:
            raise self.error
        return self.data

    def close(self) -> None:
        pass


class FakeClient:
    def __init__(
        self,
        connect_error: Exception | None = None,
        *,
        code: int = 0,
        read_error: Exception | None = None,
    ) -> None:
        self.connect_error = connect_error
        self.code = code
        self.read_error = read_error
        self.connect_kwargs: dict[str, Any] = {}
        self.transport = FakeTransport()
        self.closed = False
        self.policy: object = None
        self.last: tuple[FakeStream, ...] = ()

    def load_host_keys(self, _path: str) -> None:
        pass

    def set_missing_host_key_policy(self, policy: object) -> None:
        self.policy = policy

    def connect(self, **kwargs: Any) -> None:
        self.connect_kwargs = kwargs
        if self.connect_error:
            raise self.connect_error

    def get_transport(self) -> FakeTransport:
        return self.transport

    def exec_command(self, command: str, timeout: float) -> tuple[FakeStream, ...]:
        channel = FakeChannel(self.code)
        self.last = (
            FakeStream(b"", channel),
            FakeStream(b"out", channel, self.read_error),
            FakeStream(b"", channel),
        )
        return self.last

    def close(self) -> None:
        self.closed = True


@pytest.fixture
def known_hosts(tmp_path: Path) -> str:
    path = tmp_path / "known_hosts"
    path.write_text("", encoding="utf-8")
    return str(path)


def _executor(known_hosts: str, client: FakeClient, **kwargs: Any) -> SSHExecutor:
    return SSHExecutor(
        "web01", "auditor", known_hosts=known_hosts, client_factory=lambda: client, **kwargs
    )  # type: ignore[arg-type,return-value]


def test_unknown_host_is_rejected_with_clear_error(known_hosts: str) -> None:
    client = FakeClient(paramiko.SSHException("Server 'web01' not found in known_hosts"))
    with pytest.raises(HostKeyValidationError, match="not in known_hosts"):
        _executor(known_hosts, client)
    assert client.closed


def test_changed_host_key_is_rejected(known_hosts: str) -> None:
    error = paramiko.BadHostKeyException("web01", FakeKey(), FakeKey())  # type: ignore[arg-type]
    with pytest.raises(HostKeyValidationError, match="does not match"):
        _executor(known_hosts, FakeClient(error))


def test_authentication_failure_is_connection_error(known_hosts: str) -> None:
    with pytest.raises(TargetConnectionError, match="authentication"):
        _executor(known_hosts, FakeClient(paramiko.AuthenticationException("denied")))


def test_network_failure_is_connection_error(known_hosts: str) -> None:
    with pytest.raises(TargetConnectionError, match="could not connect"):
        _executor(known_hosts, FakeClient(OSError("unreachable")))


def test_connection_uses_reject_policy_keepalive_and_fingerprint(known_hosts: str) -> None:
    client = FakeClient()
    executor = _executor(known_hosts, client, allow_agent=False)
    assert isinstance(client.policy, paramiko.RejectPolicy)
    assert client.connect_kwargs["allow_agent"] is False
    assert client.transport.keepalive == 30
    assert executor.host_key_fingerprint is not None
    assert executor.host_key_fingerprint.startswith("ssh-ed25519 SHA256:")


def test_command_timeout_is_reported(known_hosts: str) -> None:
    executor = _executor(known_hosts, FakeClient(read_error=TimeoutError()))
    result = executor.run("uname -r")
    assert result.timed_out is True


def test_channel_failure_is_transport_error(known_hosts: str) -> None:
    executor = _executor(known_hosts, FakeClient(read_error=EOFError()))
    result = executor.run("uname -r")
    assert result.transport_error is not None


def test_missing_exit_status_is_transport_error(known_hosts: str) -> None:
    result = _executor(known_hosts, FakeClient(code=-1)).run("uname -r")
    assert result.transport_error is not None


def test_command_not_found_is_marked_unavailable(known_hosts: str) -> None:
    result = _executor(known_hosts, FakeClient(code=127)).run("missing-tool")
    assert result.unavailable is True


def test_corrupt_known_hosts_is_rejected(tmp_path: Path) -> None:
    corrupt = tmp_path / "known_hosts"
    corrupt.write_text("web01 ssh-ed25519 not-base64!\n", encoding="utf-8")
    with pytest.raises(HostKeyValidationError, match="could not be read"):
        SSHExecutor("web01", "auditor", known_hosts=str(corrupt))


def test_stdin_is_sent_on_the_channel_and_never_in_the_result(known_hosts: str) -> None:
    client = FakeClient()
    result = _executor(known_hosts, client).run("sudo -S -p '' -v", stdin="s3cret\n")
    stdin_stream = client.last[0]
    assert stdin_stream.written == "s3cret\n"
    assert stdin_stream.channel.write_shutdown is True
    assert "s3cret" not in result.model_dump_json()


def test_stdin_is_closed_even_without_data(known_hosts: str) -> None:
    client = FakeClient()
    _executor(known_hosts, client).run("uname -r")
    assert client.last[0].written == ""
    assert client.last[0].channel.write_shutdown is True


def test_parse_proxy_jump() -> None:
    assert parse_proxy_jump("bastion@example.org:2222") == ("bastion", "example.org", 2222)


def test_parse_proxy_jump_rejects_invalid_target() -> None:
    with pytest.raises(ValueError, match="USER@HOST"):
        parse_proxy_jump("example.org")
