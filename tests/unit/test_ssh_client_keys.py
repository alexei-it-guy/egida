"""Which keys EGIDA offers: --key, the agent's and the default files, never more."""

from pathlib import Path
from typing import Any

import asyncssh
import pytest

import egida.execution.ssh as ssh_module
from egida.core.exceptions import TargetConnectionError
from egida.execution.ssh import ClientKeys, SSHExecutor
from egida.execution.ssh import _agent_keys as real_agent_keys
from egida.execution.ssh import default_client_keys as real_default_client_keys


def _pair() -> Any:
    (pair,) = asyncssh.load_keypairs([asyncssh.generate_private_key("ssh-ed25519")])
    return pair


class FakeAgent:
    def __init__(self, keys: list[Any] | Exception) -> None:
        self.keys = keys
        self.closed = 0

    async def get_keys(self) -> list[Any]:
        if isinstance(self.keys, Exception):
            raise self.keys
        return self.keys

    def close(self) -> None:
        self.closed += 1


@pytest.fixture
def agent(monkeypatch: pytest.MonkeyPatch) -> FakeAgent:
    """A running agent with one key, reached through the real ``_agent_keys``."""
    fake = FakeAgent([_pair()])
    opened: list[None] = []

    async def connect_agent() -> FakeAgent:
        opened.append(None)
        return fake

    monkeypatch.setattr(ssh_module, "_agent_keys", real_agent_keys)
    monkeypatch.setattr(asyncssh, "connect_agent", connect_agent)
    fake.opened = opened  # type: ignore[attr-defined]
    return fake


@pytest.fixture
def default_key(monkeypatch: pytest.MonkeyPatch) -> Any:
    pair = _pair()
    monkeypatch.setattr(ssh_module, "default_client_keys", lambda ssh_dir=None: [pair])
    return pair


@pytest.fixture
def key_file(tmp_path: Path) -> str:
    path = tmp_path / "id_test"
    path.write_bytes(asyncssh.generate_private_key("ssh-ed25519").export_private_key())
    return str(path)


def _public(keys: list[Any]) -> list[bytes]:
    return [key.public_data for key in keys]


async def test_without_the_agent_the_agent_is_never_opened(
    agent: FakeAgent, default_key: Any, key_file: str
) -> None:
    keys = await ClientKeys.gather(key_file, None, allow_agent=False)
    assert len(keys.keys) == 1 and keys.agent is None
    assert agent.opened == []  # type: ignore[attr-defined]
    # Nothing at all without a key file: the default files come only with the agent.
    assert (await ClientKeys.gather(None, None, allow_agent=False)).keys == []


async def test_with_the_agent_and_no_key_file_it_offers_agent_then_default_keys(
    agent: FakeAgent, default_key: Any
) -> None:
    keys = await ClientKeys.gather(None, None, allow_agent=True)
    assert _public(keys.keys) == _public(agent.keys) + [default_key.public_data]  # type: ignore[operator]
    keys.close()
    keys.close()
    assert agent.closed == 1


async def test_a_key_file_comes_first_and_replaces_the_default_files(
    agent: FakeAgent, default_key: Any, key_file: str
) -> None:
    keys = await ClientKeys.gather(key_file, None, allow_agent=True)
    assert len(keys.keys) == 2
    assert keys.keys[1].public_data == agent.keys[0].public_data  # type: ignore[index]
    assert default_key.public_data not in _public(keys.keys)


@pytest.mark.parametrize("failure", [OSError("no agent"), ValueError("bad agent")])
async def test_no_agent_answering_is_not_an_error(
    monkeypatch: pytest.MonkeyPatch, failure: Exception
) -> None:
    async def connect_agent() -> Any:
        raise failure

    monkeypatch.setattr(asyncssh, "connect_agent", connect_agent)
    assert await real_agent_keys() == (None, [])


async def test_an_agent_that_fails_to_list_keys_is_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeAgent(ValueError("Unable to connect to SSH agent"))

    async def connect_agent() -> FakeAgent:
        return fake

    monkeypatch.setattr(asyncssh, "connect_agent", connect_agent)
    assert await real_agent_keys() == (None, [])
    assert fake.closed == 1


def test_default_files_skip_encrypted_broken_and_missing_keys(tmp_path: Path) -> None:
    plain = asyncssh.generate_private_key("ssh-ed25519")
    (tmp_path / "id_ed25519").write_bytes(plain.export_private_key())
    encrypted = asyncssh.generate_private_key("ecdsa-sha2-nistp256")
    (tmp_path / "id_ecdsa").write_bytes(encrypted.export_private_key("openssh", "pw"))
    (tmp_path / "id_rsa").write_text("not a key\n", encoding="utf-8")
    (tmp_path / "other_key").write_bytes(
        asyncssh.generate_private_key("ssh-ed25519").export_private_key()
    )
    (key,) = real_default_client_keys(tmp_path)
    assert key.public_data == plain.public_data
    assert real_default_client_keys(tmp_path / "missing") == []


@pytest.mark.parametrize(
    ("allow_agent", "message"),
    [(True, "Start an agent"), (False, "choose a key file, or allow the SSH agent")],
)
async def test_nothing_to_log_in_with_fails_before_connecting(
    tmp_path: Path, allow_agent: bool, message: str
) -> None:
    known = tmp_path / "known_hosts"
    known.write_text("", encoding="utf-8")
    calls: list[str] = []

    async def connector(host: str, **_options: Any) -> Any:
        calls.append(host)
        raise AssertionError("must not connect")

    with pytest.raises(TargetConnectionError, match=message):
        await SSHExecutor.connect(
            "web01",
            "auditor",
            known_hosts=str(known),
            allow_agent=allow_agent,
            connector=connector,
        )
    assert calls == []


async def test_a_password_login_offers_no_key_and_never_opens_the_agent(
    tmp_path: Path, agent: FakeAgent, default_key: Any
) -> None:
    known = tmp_path / "known_hosts"
    known.write_text("", encoding="utf-8")
    seen: list[dict[str, Any]] = []

    async def connector(host: str, **options: Any) -> Any:
        seen.append(options)
        raise asyncssh.PermissionDenied("denied")

    with pytest.raises(TargetConnectionError, match="authentication"):
        await SSHExecutor.connect(
            "web01",
            "auditor",
            known_hosts=str(known),
            allow_agent=False,
            password="pw",
            connector=connector,
        )
    (options,) = seen
    assert options["client_keys"] is None and "agent_path" not in options
    assert options["client_factory"]().public_key_auth_requested() is None
    assert agent.opened == []  # type: ignore[attr-defined]


async def test_the_agent_is_closed_once_the_login_is_done(tmp_path: Path, agent: FakeAgent) -> None:
    known = tmp_path / "known_hosts"
    known.write_text("", encoding="utf-8")

    async def connector(host: str, **options: Any) -> Any:
        (offered,) = options["client_factory"]().public_key_auth_requested()
        assert offered.public_data == agent.keys[0].public_data  # type: ignore[index]
        assert agent.closed == 0  # agent keys sign through it during the login
        raise asyncssh.PermissionDenied("denied")

    with pytest.raises(TargetConnectionError):
        await SSHExecutor.connect("web01", "auditor", known_hosts=str(known), connector=connector)
    assert agent.closed == 1


def test_keys_are_handed_over_once() -> None:
    pair = _pair()
    client = ssh_module._KeyClient([pair])
    assert client.public_key_auth_requested() == [pair]
    assert client.public_key_auth_requested() is None


@pytest.mark.parametrize("allow_agent", [True, False])
def test_asyncssh_itself_reads_neither_an_agent_nor_default_keys(
    monkeypatch: pytest.MonkeyPatch, allow_agent: bool
) -> None:
    # On Windows an empty agent path meant "the default agent", so the old
    # agent_path=None of --no-agent still reached Pageant or the OpenSSH agent pipe.
    monkeypatch.setenv("SSH_AUTH_SOCK", "/tmp/agent.sock")
    options = ssh_module._connection_options(
        user="auditor",
        port=22,
        known_hosts=asyncssh.import_known_hosts(""),
        keys=ClientKeys([_pair()], allow_agent=allow_agent),
        password=None,
        timeout=5,
    )
    prepared = asyncssh.SSHClientConnectionOptions(**options)
    assert prepared.agent_path is None
    assert prepared.client_keys is None
    assert prepared.pkcs11_provider is None
