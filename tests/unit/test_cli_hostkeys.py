"""``egida hostkeys add`` against a real in-process SSH server, and the error that
points to it. The server runs on its own thread: the command starts its own event loop."""

import asyncio
import threading
import warnings
from collections.abc import Iterator
from importlib import import_module
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    import asyncssh

from egida.cli.app import app
from egida.core.exceptions import HostKeyValidationError
from egida.execution.ssh import _translate


class _Server(asyncssh.SSHServer):
    attempts: list[str] = []

    def begin_auth(self, username: str) -> bool:
        _Server.attempts.append(username)
        return True


class LabServer:
    def __init__(self) -> None:
        self.key = asyncssh.generate_private_key("ssh-ed25519")
        self.loop = asyncio.new_event_loop()
        self.ready = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.port = 0

    def _serve(self) -> None:
        asyncio.set_event_loop(self.loop)

        async def start() -> None:
            self.server = await asyncssh.listen(
                "127.0.0.1", 0, server_host_keys=[self.key], server_factory=_Server
            )
            self.port = self.server.sockets[0].getsockname()[1]
            self.ready.set()

        self.loop.run_until_complete(start())
        self.loop.run_forever()

    @property
    def digest(self) -> str:
        return str(self.key.convert_to_public().get_fingerprint("sha256"))

    def line(self) -> str:
        return f"[127.0.0.1]:{self.port} {self.key.export_public_key().decode()}"

    def stop(self) -> None:
        async def close() -> None:
            self.server.close()
            await self.server.wait_closed()

        asyncio.run_coroutine_threadsafe(close(), self.loop).result(5)
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(5)


@pytest.fixture
def server() -> Iterator[LabServer]:
    lab = LabServer()
    lab.thread.start()
    assert lab.ready.wait(5)
    _Server.attempts = []
    yield lab
    lab.stop()


def _add(server: LabServer, known: Path, *extra: str, answer: str = "") -> Any:
    args = ["hostkeys", "add", "auditor@127.0.0.1", "--port", str(server.port)]
    args += ["--known-hosts", str(known), "--timeout", "5", *extra]
    return CliRunner().invoke(app, args, input=answer)


@pytest.fixture
def terminal(monkeypatch: Any) -> None:
    monkeypatch.setattr(import_module("egida.cli.hostkeys"), "_interactive", lambda: True)


def test_typing_yes_trusts_the_shown_key_without_sending_credentials(
    server: LabServer, tmp_path: Path, terminal: None
) -> None:
    known = tmp_path / "known_hosts"

    result = _add(server, known, answer="yes\n")

    assert result.exit_code == 0, result.output
    assert f"ssh-ed25519 {server.digest}" in result.output
    assert "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub" in result.output
    assert known.read_text(encoding="utf-8").strip() == server.line().strip()
    assert _Server.attempts == []
    again = _add(server, known)
    assert again.exit_code == 0 and "already trusted" in again.output


@pytest.mark.parametrize("answer", ["", "y\n", "no\n", "sí\n"])
def test_anything_but_yes_saves_nothing(
    server: LabServer, tmp_path: Path, terminal: None, answer: str
) -> None:
    known = tmp_path / "known_hosts"

    result = _add(server, known, answer=answer)

    assert result.exit_code == 1
    assert not known.exists() or known.read_text(encoding="utf-8") == ""


def test_without_a_terminal_it_needs_the_expected_fingerprint(
    server: LabServer, tmp_path: Path
) -> None:
    known = tmp_path / "known_hosts"

    piped = _add(server, known, answer="yes\n")
    wrong = _add(server, known, "--fingerprint", "SHA256:" + "A" * 43)
    right = _add(server, known, "--fingerprint", f"ssh-ed25519 {server.digest}")

    assert piped.exit_code == 2 and "interactive terminal" in piped.output
    assert wrong.exit_code == 2 and "does not match --fingerprint" in wrong.output
    assert right.exit_code == 0, right.output
    assert known.read_text(encoding="utf-8").strip() == server.line().strip()
    assert _Server.attempts == []


def test_a_changed_key_is_never_replaced(server: LabServer, tmp_path: Path, terminal: None) -> None:
    known = tmp_path / "known_hosts"
    other = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
    known.write_text(f"[127.0.0.1]:{server.port} {other}", encoding="utf-8")
    before = known.read_text(encoding="utf-8")

    result = _add(server, known, answer="yes\n")

    assert result.exit_code == 2 and "does not match" in result.output
    assert known.read_text(encoding="utf-8") == before


def _rejection(known: Path, port: int = 22) -> str:
    error = _translate(
        asyncssh.HostKeyNotVerifiable("Host key is not trusted"),
        "auditor",
        "web01",
        port,
        known_hosts=str(known),
    )
    assert isinstance(error, HostKeyValidationError)
    return str(error)


def test_rejection_tells_an_unknown_key_from_a_changed_or_revoked_one(tmp_path: Path) -> None:
    key = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode().strip()
    empty, stored, revoked = (tmp_path / name for name in ("empty", "stored", "revoked"))
    empty.write_text("other " + key + "\n", encoding="utf-8")
    stored.write_text("web01 " + key + "\n", encoding="utf-8")
    revoked.write_text("@revoked web01 " + key + "\n", encoding="utf-8")

    unknown = _rejection(empty, 2222)
    assert "not in known_hosts yet" in unknown and "MITM" not in unknown
    assert "egida hostkeys add auditor@web01 --port 2222" in unknown
    assert "MITM" in _rejection(stored) and "hostkeys add" not in _rejection(stored)
    assert "revoked" in _rejection(revoked)
