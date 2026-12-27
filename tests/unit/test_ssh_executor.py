"""SSHExecutor tests: error mapping with a fake connector, protocol behaviour with a real
in-process AsyncSSH server (no network access needed)."""

import warnings
from pathlib import Path
from typing import Any

import pytest

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    import asyncssh

import egida.execution.ssh as ssh_module
from egida.core.exceptions import (
    HostKeyValidationError,
    KeyPassphraseError,
    TargetConnectionError,
)
from egida.execution.ssh import (
    SSHExecutor,
    _application_data_dir,
    enroll_unknown_host_keys,
    host_key_state,
    key_is_encrypted,
    load_client_key,
    parse_proxy_jump,
    probe_host_key,
)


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


@pytest.fixture(autouse=True)
def agent_key(monkeypatch: pytest.MonkeyPatch) -> Any:
    """A fake agent with one key, so a test without --key or password can still log in."""
    (pair,) = asyncssh.load_keypairs([asyncssh.generate_private_key("ssh-ed25519")])

    async def agent() -> tuple[Any | None, list[Any]]:
        return None, [pair]

    monkeypatch.setattr(ssh_module, "_agent_keys", agent)
    return pair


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
    with pytest.raises(HostKeyValidationError, match="not in known_hosts yet"):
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


@pytest.fixture
def keys(tmp_path: Path) -> dict[str, str]:
    """Private keys on disk: plain, encrypted (OpenSSH and PKCS#8), and not a key."""
    paths = {}
    formats = {
        "plain": ("ssh-ed25519", "openssh", None),
        "openssh": ("ssh-ed25519", "openssh", "kp-s3cret"),
        "pkcs8": ("ecdsa-sha2-nistp256", "pkcs8-pem", "kp-s3cret"),
    }
    for name, (algorithm, form, passphrase) in formats.items():
        key = asyncssh.generate_private_key(algorithm)
        path = tmp_path / name
        path.write_bytes(key.export_private_key(form, passphrase=passphrase))
        paths[name] = str(path)
    (tmp_path / "junk").write_text("not a key\n", encoding="utf-8")
    paths["junk"] = str(tmp_path / "junk")
    paths["missing"] = str(tmp_path / "missing")
    return paths


async def test_connection_options_are_strict(known_hosts: str, keys: dict[str, str]) -> None:
    connector = FakeConnector(FakeConnection())
    executor = await _executor(
        known_hosts, connector, allow_agent=False, key_filename=keys["plain"]
    )
    _host, options = connector.calls[0]
    assert options["known_hosts"] == known_hosts
    assert options["agent_forwarding"] is False
    # None makes AsyncSSH skip the agent and ~/.ssh; EGIDA's client offers the keys.
    assert options["client_keys"] is None
    (pair,) = _offered(options)
    assert isinstance(pair, asyncssh.SSHKeyPair)
    assert options["keepalive_interval"] == 30
    assert options["config"] == []
    assert executor.host_key_fingerprint == "ssh-ed25519 SHA256:fake"


async def test_password_is_passed_only_to_the_target_connection(known_hosts: str) -> None:
    jump, target = FakeConnection(), FakeConnection()
    connector = FakeConnector(jump, target)
    await _executor(
        known_hosts,
        connector,
        proxy_jump="bastion@gw",
        password="ssh-secret",
    )
    jump_options = connector.calls[0][1]
    target_options = connector.calls[1][1]
    assert "password" not in jump_options
    assert target_options["password"] == "ssh-secret"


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


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("bastion@example.org", ("bastion", "example.org", 22)),
        # A bare IPv6 address has no port: "::1" must not become host ":" and port 1.
        ("bastion@2001:db8::1", ("bastion", "2001:db8::1", 22)),
        ("bastion@[2001:db8::1]:2222", ("bastion", "2001:db8::1", 2222)),
        ("admin@corp@bastion:2222", ("admin@corp", "bastion", 2222)),
    ],
)
def test_parse_proxy_jump_hosts(value: str, expected: tuple[str, str, int]) -> None:
    assert parse_proxy_jump(value) == expected


@pytest.mark.parametrize("value", ["b@host:0", "b@host:x", "b@[::1", "b@host/x:22", "b@:22"])
def test_parse_proxy_jump_rejects_malformed_hosts(value: str) -> None:
    with pytest.raises(ValueError, match="proxy_jump"):
        parse_proxy_jump(value)


def test_egida_host_key_store_uses_platform_data_directories() -> None:
    home = Path.home()
    local_app_data = home / "local-app-data"
    assert (
        _application_data_dir("win32", home, {"LOCALAPPDATA": str(local_app_data)})
        == local_app_data / "EGIDA"
    )
    assert _application_data_dir("darwin", home, {}) == (
        home / "Library" / "Application Support" / "EGIDA"
    )
    xdg_data_home = home / "xdg-data"
    assert (
        _application_data_dir("linux", home, {"XDG_DATA_HOME": str(xdg_data_home)})
        == xdg_data_home / "egida"
    )
    assert _application_data_dir("linux", home, {}) == home / ".local" / "share" / "egida"


async def test_missing_default_host_key_store_is_created(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    path = tmp_path / "EGIDA" / "known_hosts"
    monkeypatch.setattr(ssh_module, "DEFAULT_KNOWN_HOSTS", path)
    connector = FakeConnector(FakeConnection())

    executor = await SSHExecutor.connect(
        "web01", "auditor", known_hosts=str(path), connector=connector
    )

    assert path.is_file()
    assert path.read_text(encoding="utf-8") == ""
    await executor.close()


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


def _offered(options: dict[str, Any]) -> list[Any]:
    """The keys EGIDA's client hands AsyncSSH for public-key auth."""
    return options["client_factory"]().public_key_auth_requested() or []


async def _real_connect(**options: Any) -> Any:
    return await asyncssh.connect(**options)


async def test_real_server_rejects_missing_password(ssh_server: Any) -> None:
    port, known, _host_key = ssh_server

    async def connector(host: str, **options: Any) -> Any:
        options.pop("agent_path", None)
        return await _real_connect(host=host, **options)

    with pytest.raises(TargetConnectionError, match="authentication"):
        await SSHExecutor.connect(
            "127.0.0.1",
            "auditor",
            port=port,
            known_hosts=known,
            connector=connector,
        )


async def test_real_server_runs_commands_and_reports_fingerprint(ssh_server: Any) -> None:
    port, known, host_key = ssh_server

    async def connector(host: str, **options: Any) -> Any:
        options.pop("agent_path", None)
        return await _real_connect(host=host, **options)

    executor = await SSHExecutor.connect(
        "127.0.0.1",
        "auditor",
        port=port,
        known_hosts=known,
        password="pw",
        connector=connector,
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
        # Empty content (an apply-mode marker file) must not wait for EOF until timeout.
        blank = await executor.run("read-stdin", stdin="", timeout=3)
        assert (blank.timed_out, blank.stdout) == (False, "got 0 bytes\n")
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


async def test_unknown_host_key_requires_acceptance_before_saving_or_authentication(
    tmp_path: Path,
) -> None:
    auth_attempts: list[str] = []

    class TrackingServer(_Server):
        def begin_auth(self, username: str) -> bool:
            auth_attempts.append(username)
            return True

    host_key = asyncssh.generate_private_key("ssh-ed25519")
    server = await asyncssh.listen(
        "127.0.0.1", 0, server_host_keys=[host_key], server_factory=TrackingServer
    )
    port = server.sockets[0].getsockname()[1]
    known = tmp_path / ".ssh" / "known_hosts"
    try:
        probe = await probe_host_key("127.0.0.1", port, 3)
        assert probe.fingerprint.endswith(host_key.convert_to_public().get_fingerprint("sha256"))
        assert auth_attempts == []

        async def reject(_probe: Any) -> bool:
            return False

        accepted = await enroll_unknown_host_keys(
            host="127.0.0.1",
            port=port,
            known_hosts=str(known),
            timeout=3,
            confirm=reject,
        )
        assert accepted is False
        assert not known.exists()
        assert auth_attempts == []

        async def accept(_probe: Any) -> bool:
            return True

        accepted = await enroll_unknown_host_keys(
            host="127.0.0.1",
            port=port,
            known_hosts=str(known),
            timeout=3,
            confirm=accept,
        )
        assert accepted is True
        assert host_key_state(probe, str(known)) == "trusted"
        assert auth_attempts == []
    finally:
        server.close()
        await server.wait_closed()


async def test_changed_host_key_is_not_offered_for_replacement(
    ssh_server: Any, tmp_path: Path
) -> None:
    port, _known, _host_key = ssh_server
    changed = tmp_path / "known_hosts"
    other_key = asyncssh.generate_private_key("ssh-ed25519")
    changed.write_text(
        f"[127.0.0.1]:{port} {other_key.export_public_key().decode()}",
        encoding="utf-8",
    )
    original = changed.read_text(encoding="utf-8")
    prompted = False

    async def confirm(_probe: Any) -> bool:
        nonlocal prompted
        prompted = True
        return True

    with pytest.raises(HostKeyValidationError, match="does not match"):
        await enroll_unknown_host_keys(
            host="127.0.0.1",
            port=port,
            known_hosts=str(changed),
            timeout=3,
            confirm=confirm,
        )
    assert prompted is False
    assert changed.read_text(encoding="utf-8") == original


async def test_proxy_jump_keys_are_confirmed_before_target_authentication(
    tmp_path: Path,
) -> None:
    target_auth_attempts: list[str] = []
    client_key = asyncssh.generate_private_key("ssh-ed25519")
    client_public_key = client_key.convert_to_public().export_public_key()
    jump_host_key = asyncssh.generate_private_key("ssh-ed25519")
    target_host_key = asyncssh.generate_private_key("ssh-ed25519")

    class JumpServer(asyncssh.SSHServer):
        def begin_auth(self, _username: str) -> bool:
            return True

        def public_key_auth_supported(self) -> bool:
            return True

        def validate_public_key(self, _username: str, key: Any) -> bool:
            return key.export_public_key() == client_public_key

        def connection_requested(
            self, _host: str, _port: int, _orig_host: str, _orig_port: int
        ) -> bool:
            return True

    class TrackingTargetServer(_Server):
        def begin_auth(self, username: str) -> bool:
            target_auth_attempts.append(username)
            return True

    jump_server = await asyncssh.listen(
        "127.0.0.1", 0, server_host_keys=[jump_host_key], server_factory=JumpServer
    )
    target_server = await asyncssh.listen(
        "127.0.0.1",
        0,
        server_host_keys=[target_host_key],
        server_factory=TrackingTargetServer,
    )
    jump_port = jump_server.sockets[0].getsockname()[1]
    target_port = target_server.sockets[0].getsockname()[1]
    key_file = tmp_path / "client_key"
    key_file.write_bytes(client_key.export_private_key())
    known = tmp_path / "known_hosts"
    confirmations: list[tuple[str, int]] = []

    async def accept(probe: Any) -> bool:
        confirmations.append((probe.host, probe.port))
        return True

    try:
        accepted = await enroll_unknown_host_keys(
            host="127.0.0.1",
            port=target_port,
            known_hosts=str(known),
            timeout=3,
            confirm=accept,
            key_filename=str(key_file),
            allow_agent=False,
            proxy_jump=f"bastion@127.0.0.1:{jump_port}",
        )
        assert accepted is True
        assert confirmations == [("127.0.0.1", jump_port), ("127.0.0.1", target_port)]
        assert target_auth_attempts == []
        assert known.exists()
    finally:
        jump_server.close()
        target_server.close()
        await jump_server.wait_closed()
        await target_server.wait_closed()


async def _multi_key_server(*keys: Any) -> Any:
    return await asyncssh.listen(
        "127.0.0.1", 0, server_host_keys=list(keys), server_factory=_Server
    )


async def test_a_stored_key_of_another_type_is_recognised_not_taken_for_a_change(
    tmp_path: Path,
) -> None:
    ed25519 = asyncssh.generate_private_key("ssh-ed25519")
    ecdsa = asyncssh.generate_private_key("ecdsa-sha2-nistp256")
    server = await _multi_key_server(ed25519, ecdsa)
    port = server.sockets[0].getsockname()[1]
    try:
        # Store the key the server does NOT present by default, as when it was
        # enrolled by another client or another AsyncSSH version.
        default = await probe_host_key("127.0.0.1", port, 3)
        other = ecdsa if default.key.get_algorithm() == "ssh-ed25519" else ed25519
        known = tmp_path / "known_hosts"
        known.write_text(
            f"[127.0.0.1]:{port} {other.export_public_key().decode()}", encoding="utf-8"
        )
        asked: list[Any] = []

        async def confirm(probe: Any) -> bool:
            asked.append(probe)
            return True

        probe = await probe_host_key("127.0.0.1", port, 3, known_hosts=str(known))
        accepted = await enroll_unknown_host_keys(
            host="127.0.0.1", port=port, known_hosts=str(known), timeout=3, confirm=confirm
        )

        assert probe.key.get_algorithm() == other.get_algorithm()
        assert host_key_state(probe, str(known)) == "trusted"
        assert accepted is True and asked == []  # already trusted: nothing to confirm
    finally:
        server.close()
        await server.wait_closed()


async def test_a_server_without_the_stored_key_type_is_a_changed_key(tmp_path: Path) -> None:
    server = await _multi_key_server(asyncssh.generate_private_key("ssh-ed25519"))
    port = server.sockets[0].getsockname()[1]
    stored = asyncssh.generate_private_key("ecdsa-sha2-nistp256").export_public_key().decode()
    known = tmp_path / "known_hosts"
    known.write_text(f"[127.0.0.1]:{port} {stored}", encoding="utf-8")
    before = known.read_text(encoding="utf-8")

    async def confirm(_probe: Any) -> bool:
        raise AssertionError("a changed key must not be offered")

    try:
        with pytest.raises(HostKeyValidationError, match="does not match known_hosts"):
            await enroll_unknown_host_keys(
                host="127.0.0.1", port=port, known_hosts=str(known), timeout=3, confirm=confirm
            )
        assert known.read_text(encoding="utf-8") == before
    finally:
        server.close()
        await server.wait_closed()


async def test_probe_ignores_the_users_openssh_known_hosts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """asyncssh falls back to ~/.ssh/known_hosts when known_hosts is empty: the probe must
    trust nothing, or a server already in that file is "trusted" and the probe ends in a
    failed login instead of showing the key."""
    auth_attempts: list[str] = []

    class TrackingServer(_Server):
        def begin_auth(self, username: str) -> bool:
            auth_attempts.append(username)
            return True

    host_key = asyncssh.generate_private_key("ssh-ed25519")
    server = await asyncssh.listen(
        "127.0.0.1", 0, server_host_keys=[host_key], server_factory=TrackingServer
    )
    port = server.sockets[0].getsockname()[1]
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    public = host_key.convert_to_public().export_public_key().decode().strip()
    (home / ".ssh" / "known_hosts").write_text(f"[127.0.0.1]:{port} {public}\n", "utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    try:
        probe = await probe_host_key("127.0.0.1", port, 3)
        assert probe.fingerprint.endswith(host_key.convert_to_public().get_fingerprint("sha256"))
        assert auth_attempts == []  # the key was never taken as trusted
    finally:
        server.close()
        await server.wait_closed()


# --- Encrypted private keys ------------------------------------------------------------


@pytest.mark.parametrize("name", ["openssh", "pkcs8"])
def test_an_encrypted_key_is_decrypted_here_with_its_passphrase(
    keys: dict[str, str], name: str
) -> None:
    assert key_is_encrypted(keys[name])
    with pytest.raises(KeyPassphraseError, match="passphrase is needed") as needed:
        load_client_key(keys[name])
    assert needed.value.needed and needed.value.path == keys[name]
    with pytest.raises(KeyPassphraseError, match="incorrect") as wrong:
        load_client_key(keys[name], "wrong")
    assert not wrong.value.needed
    assert "wrong" not in str(wrong.value)
    (pair,) = load_client_key(keys[name], "kp-s3cret")
    assert isinstance(pair, asyncssh.SSHKeyPair)


def test_a_plain_key_needs_no_passphrase(keys: dict[str, str]) -> None:
    assert not key_is_encrypted(keys["plain"])
    assert len(load_client_key(keys["plain"])) == 1


@pytest.mark.parametrize(
    ("name", "message"), [("junk", "not a private key"), ("missing", "could not read")]
)
def test_an_unreadable_key_is_a_connection_error_not_a_passphrase_one(
    keys: dict[str, str], name: str, message: str
) -> None:
    for check in (lambda: key_is_encrypted(keys[name]), lambda: load_client_key(keys[name], "x")):
        with pytest.raises(TargetConnectionError, match=message) as error:
            check()
        assert not isinstance(error.value, KeyPassphraseError)


async def test_the_passphrase_never_reaches_asyncssh(
    known_hosts: str, keys: dict[str, str]
) -> None:
    jump, target = FakeConnection(), FakeConnection()
    connector = FakeConnector(jump, target)
    await _executor(
        known_hosts,
        connector,
        key_filename=keys["openssh"],
        passphrase="kp-s3cret",
        proxy_jump="bastion@gw",
    )
    for _host, options in connector.calls:
        pair, _agent_key = _offered(options)  # the --key file first, then the agent's
        assert isinstance(pair, asyncssh.SSHKeyPair)
        assert "kp-s3cret" not in repr(options) and "passphrase" not in options


async def test_a_wrong_passphrase_fails_before_any_connection(
    known_hosts: str, keys: dict[str, str]
) -> None:
    connector = FakeConnector(FakeConnection(), FakeConnection())
    for kwargs in ({}, {"proxy_jump": "bastion@gw"}):
        with pytest.raises(KeyPassphraseError):
            await _executor(
                known_hosts, connector, key_filename=keys["openssh"], passphrase="no", **kwargs
            )
    assert connector.calls == []


class _KeyServer(asyncssh.SSHServer):
    def __init__(self, authorized: asyncssh.SSHKey) -> None:
        self.authorized = authorized

    def begin_auth(self, username: str) -> bool:
        return True

    def public_key_auth_supported(self) -> bool:
        return True

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        return username == "auditor" and key.public_data == self.authorized.public_data


async def test_real_server_accepts_an_encrypted_key_with_its_passphrase(tmp_path: Path) -> None:
    host_key = asyncssh.generate_private_key("ssh-ed25519")
    client_key = asyncssh.generate_private_key("ssh-ed25519")
    key_path = tmp_path / "id_ed25519"
    key_path.write_bytes(client_key.export_private_key("openssh", passphrase="kp-s3cret"))
    public = client_key.convert_to_public()
    server = await asyncssh.listen(
        "127.0.0.1",
        0,
        server_host_keys=[host_key],
        server_factory=lambda: _KeyServer(public),
        process_factory=_handle,
    )
    port = server.sockets[0].getsockname()[1]
    known = tmp_path / "known_hosts"
    known.write_text(
        f"[127.0.0.1]:{port} {host_key.export_public_key().decode()}", encoding="utf-8"
    )

    async def connector(host: str, **options: Any) -> Any:
        options["agent_path"] = None
        return await asyncssh.connect(host, **options)

    try:
        executor = await SSHExecutor.connect(
            "127.0.0.1",
            "auditor",
            port=port,
            known_hosts=str(known),
            key_filename=str(key_path),
            passphrase="kp-s3cret",
            connector=connector,
        )
        try:
            assert (await executor.run("uname -r")).stdout == "6.1.0-test\n"
        finally:
            await executor.close()
    finally:
        server.close()
        await server.wait_closed()
