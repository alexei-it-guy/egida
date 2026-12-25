"""An encrypted --key: its passphrase is asked once, checked locally, and kept in memory."""

import warnings
from importlib import import_module
from pathlib import Path
from typing import Any

import pytest
import typer
from typer.testing import CliRunner

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    import asyncssh

import egida.cli.keys as keys_module
from egida.cli.app import _login, app
from egida.cli.keys import key_passphrase
from egida.core.exceptions import TargetConnectionError
from egida.core.models import AuditTarget, TargetKind

cli_module = import_module("egida.cli.app")


@pytest.fixture
def encrypted(tmp_path: Path) -> Path:
    path = tmp_path / "id_ed25519"
    key = asyncssh.generate_private_key("ssh-ed25519")
    path.write_bytes(key.export_private_key("openssh", passphrase="kp-s3cret"))
    return path


@pytest.fixture
def plain(tmp_path: Path) -> Path:
    path = tmp_path / "id_plain"
    path.write_bytes(asyncssh.generate_private_key("ssh-ed25519").export_private_key("openssh"))
    return path


def _terminal(monkeypatch: pytest.MonkeyPatch, *answers: str) -> list[str]:
    """Pretend a person types ``answers``; returns the prompts shown."""
    prompts: list[str] = []
    replies = iter(answers)

    def getpass(prompt: str) -> str:
        prompts.append(prompt)
        return next(replies)

    monkeypatch.setattr(keys_module, "can_prompt", lambda: True)
    monkeypatch.setattr(keys_module.getpass, "getpass", getpass)
    return prompts


def test_no_key_or_a_plain_key_asks_for_nothing(
    monkeypatch: pytest.MonkeyPatch, plain: Path
) -> None:
    prompts = _terminal(monkeypatch)
    assert key_passphrase(None) is None
    assert key_passphrase(plain) is None
    assert prompts == []


def test_an_encrypted_key_asks_until_the_passphrase_decrypts_it(
    monkeypatch: pytest.MonkeyPatch, encrypted: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    prompts = _terminal(monkeypatch, "wrong", "kp-s3cret")
    assert key_passphrase(encrypted) == "kp-s3cret"
    assert prompts == [f"Passphrase for {encrypted}: "] * 2
    captured = capsys.readouterr()
    assert "Incorrect passphrase." in captured.err
    assert "wrong" not in captured.out + captured.err


def test_three_wrong_passphrases_end_the_command(
    monkeypatch: pytest.MonkeyPatch, encrypted: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _terminal(monkeypatch, "a", "b", "c", "kp-s3cret")
    with pytest.raises(typer.Exit) as exit_:
        key_passphrase(encrypted)
    assert exit_.value.exit_code == 2
    assert "after 3 attempts" in capsys.readouterr().err


@pytest.mark.parametrize("terminal", [True, False])
def test_without_a_terminal_or_with_non_interactive_an_encrypted_key_is_an_error(
    monkeypatch: pytest.MonkeyPatch,
    encrypted: Path,
    capsys: pytest.CaptureFixture[str],
    terminal: bool,
) -> None:
    prompts = _terminal(monkeypatch)
    monkeypatch.setattr(keys_module, "can_prompt", lambda: terminal)
    with pytest.raises(typer.Exit) as exit_:
        key_passphrase(encrypted, non_interactive=terminal)
    assert exit_.value.exit_code == 2
    assert prompts == []
    assert "ssh-agent" in capsys.readouterr().err


def test_an_unreadable_key_is_reported_without_asking(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    prompts = _terminal(monkeypatch)
    (tmp_path / "junk").write_text("nope\n", encoding="utf-8")
    with pytest.raises(typer.Exit):
        key_passphrase(tmp_path / "junk")
    assert prompts == []
    assert "not a private key" in capsys.readouterr().err


def test_audit_ssh_hands_the_passphrase_to_the_connection(
    monkeypatch: pytest.MonkeyPatch, encrypted: Path
) -> None:
    _terminal(monkeypatch, "kp-s3cret")
    received: dict[str, Any] = {}
    monkeypatch.setattr(cli_module, "_run_audit", lambda *a, **kw: received.update(kw))
    result = CliRunner().invoke(app, ["audit", "ssh", "root@web01", "--key", str(encrypted)])
    assert result.exit_code == 0, result.output
    assert received["passphrase"] == "kp-s3cret"
    assert "kp-s3cret" not in result.output


def test_audit_ssh_with_an_encrypted_key_and_no_terminal_never_connects(
    monkeypatch: pytest.MonkeyPatch, encrypted: Path
) -> None:
    monkeypatch.setattr(keys_module, "can_prompt", lambda: False)
    called: list[object] = []
    monkeypatch.setattr(cli_module, "_run_audit", lambda *a, **kw: called.append(kw))
    result = CliRunner().invoke(app, ["audit", "ssh", "root@web01", "--key", str(encrypted)])
    assert result.exit_code == 2
    assert called == []
    assert "is encrypted" in result.output


async def test_the_new_connection_test_logs_in_with_the_same_passphrase(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[str | None] = []

    async def connect(target: AuditTarget, **kwargs: Any) -> Any:
        seen.append(kwargs.get("passphrase"))
        raise TargetConnectionError("refused")

    monkeypatch.setattr(cli_module, "connect", connect)
    target = AuditTarget(kind=TargetKind.SSH, host="web01", user="root", key_filename="/k")
    login = _login(target, False, 60, "kp-s3cret")
    assert login.reconnect is not None
    assert await login.reconnect() == "refused"
    assert seen == ["kp-s3cret"]
