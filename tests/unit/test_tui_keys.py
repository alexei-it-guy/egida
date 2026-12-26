"""Encrypted keys in the TUI: the passphrase is checked locally, used, and dropped."""

import warnings
from pathlib import Path
from typing import Any

import pytest
from textual.pilot import Pilot
from textual.widgets import Button, Input, RadioButton, Static

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    import asyncssh

import egida.tui.session as session_module
from egida.core.exceptions import TargetConnectionError
from egida.core.models import AuditRule
from egida.tui.app import EgidaApp
from egida.tui.audit import AuditScreen
from egida.tui.dialogs import ApplyAuthDialog
from egida.tui.session import (
    ApplyCredentials,
    AuditSession,
    ConnectionSettings,
    RecentStore,
    check_key_passphrase,
)
from tests.fakes import FakeHost, ok

ROOT = Path(__file__).parents[2]


@pytest.fixture
def encrypted(tmp_path: Path) -> str:
    path = tmp_path / "id_ed25519"
    key = asyncssh.generate_private_key("ssh-ed25519")
    path.write_bytes(key.export_private_key("openssh", passphrase="kp-s3cret"))
    return str(path)


@pytest.fixture
def plain(tmp_path: Path) -> str:
    path = tmp_path / "id_plain"
    path.write_bytes(asyncssh.generate_private_key("ssh-ed25519").export_private_key("openssh"))
    return str(path)


def test_the_passphrase_is_checked_against_the_local_key(
    encrypted: str, plain: str, tmp_path: Path
) -> None:
    assert check_key_passphrase(plain, "") is None
    assert check_key_passphrase(plain, "anything") is None
    with pytest.raises(ValueError, match="está cifrada"):
        check_key_passphrase(encrypted, "")
    with pytest.raises(ValueError, match="no es correcta") as wrong:
        check_key_passphrase(encrypted, "wrong")
    assert "wrong" not in str(wrong.value)
    assert check_key_passphrase(encrypted, "kp-s3cret") == "kp-s3cret"
    (tmp_path / "junk").write_text("nope\n", encoding="utf-8")
    with pytest.raises(ValueError, match="No se puede usar la clave"):
        check_key_passphrase(str(tmp_path / "junk"), "")


class _Recorder:
    def __init__(self) -> None:
        self.enroll: list[dict[str, Any]] = []
        self.connect: list[dict[str, Any]] = []


@pytest.fixture
def recorder(monkeypatch: pytest.MonkeyPatch) -> _Recorder:
    recorded = _Recorder()

    async def enroll(**kwargs: Any) -> bool:
        recorded.enroll.append(kwargs)
        return True

    async def connect(target: Any, **kwargs: Any) -> FakeHost:
        recorded.connect.append(kwargs)
        return FakeHost({"cat -- /proc/sys/kernel/randomize_va_space": ok("0\n")})

    monkeypatch.setattr(session_module, "enroll_unknown_host_keys", enroll)
    monkeypatch.setattr(session_module, "connect", connect)
    return recorded


async def _settle(app: EgidaApp, pilot: Pilot[None]) -> None:
    for _ in range(6):
        await app.workers.wait_for_complete()
        await pilot.pause()


async def _connect_with_key(app: EgidaApp, pilot: Pilot[None], key: str, passphrase: str) -> None:
    screen = app.screen
    screen.query_one("#host", Input).value = "web01"
    screen.query_one("#user", Input).value = "auditor"
    screen.query_one("#auth-key", RadioButton).value = True
    await pilot.pause()
    screen.query_one("#key", Input).value = key
    screen.query_one("#key-passphrase", Input).value = passphrase
    screen.query_one("#connect", Button).press()
    await _settle(app, pilot)


@pytest.mark.parametrize(("typed", "message"), [("", "está cifrada"), ("no", "no es correcta")])
async def test_a_missing_or_wrong_passphrase_stops_before_the_host_key_check(
    recorder: _Recorder, encrypted: str, typed: str, message: str
) -> None:
    app = EgidaApp(root=ROOT, recents=RecentStore(None))
    async with app.run_test(size=(140, 45)) as pilot:
        await _connect_with_key(app, pilot, encrypted, typed)
        status = str(app.screen.query_one("#connect-status", Static).render())
        assert message in status
        assert recorder.enroll == [] and recorder.connect == []


async def test_the_right_passphrase_opens_the_session_and_is_then_dropped(
    recorder: _Recorder, encrypted: str
) -> None:
    app = EgidaApp(root=ROOT, recents=RecentStore(None))
    async with app.run_test(size=(140, 45)) as pilot:
        connect_screen = app.screen
        await _connect_with_key(app, pilot, encrypted, "kp-s3cret")
        assert recorder.enroll[0]["passphrase"] == "kp-s3cret"
        assert recorder.connect[0]["passphrase"] == "kp-s3cret"
        assert isinstance(app.screen, AuditScreen)
        assert connect_screen.query_one("#key-passphrase", Input).value == ""
        assert "kp-s3cret" not in repr(app.screen.session.settings)


async def test_the_passphrase_field_shows_only_for_a_key_login() -> None:
    app = EgidaApp(root=ROOT, recents=RecentStore(None))
    async with app.run_test(size=(140, 45)) as pilot:
        field = app.screen.query_one("#key-passphrase", Input)
        assert field.display
        field.value = "typed"
        app.screen.query_one("#auth-agent", RadioButton).value = True
        await pilot.pause()
        assert not field.display
        assert field.value == ""


async def test_the_apply_dialog_checks_the_passphrase_before_closing(encrypted: str) -> None:
    app = EgidaApp(root=ROOT, recents=RecentStore(None))
    results: list[ApplyCredentials | None] = []
    async with app.run_test(size=(140, 45)) as pilot:
        app.push_screen(
            ApplyAuthDialog("auditor@web01", sudo=False, ssh=False, key=encrypted),
            results.append,
        )
        await pilot.pause()
        dialog = app.screen
        dialog.query_one("#key-passphrase", Input).value = "wrong"
        dialog.query_one("#confirm", Button).press()
        await pilot.pause()
        assert results == []
        assert "no es correcta" in str(dialog.query_one("#dialog-error", Static).render())
        dialog.query_one("#key-passphrase", Input).value = "kp-s3cret"
        dialog.query_one("#confirm", Button).press()
        await pilot.pause()
    (credentials,) = results
    assert credentials is not None and credentials.key_passphrase == "kp-s3cret"
    assert "kp-s3cret" not in repr(credentials)


def _session(key: str | None, auth: str = "key") -> AuditSession:
    settings = ConnectionSettings(host="web01", user="auditor", auth=auth, key_filename=key)  # type: ignore[arg-type]
    return AuditSession(settings, ROOT, lambda command, result: None)


def _rule(affects_ssh: bool) -> AuditRule:
    rule = AuditRule.model_validate(
        {
            "id": "x.y",
            "title": "x",
            "description": "x",
            "category": "ssh",
            "severity": "low",
            "distributions": ["debian"],
            "check": {
                "command": "id -u",
                "parse": "raw",
                "expect": {"operator": "equals", "value": "0"},
            },
            "remediation": "x",
        }
    )
    return rule.model_copy(update={"flags": {"affects_ssh": affects_ssh}})


def test_the_passphrase_is_asked_only_for_an_encrypted_key_and_ssh_changes(
    encrypted: str, plain: str
) -> None:
    assert _session(encrypted).needs_key_passphrase([_rule(True)])
    assert not _session(encrypted).needs_key_passphrase([_rule(False)])
    assert not _session(plain).needs_key_passphrase([_rule(True)])
    assert not _session(None, auth="agent").needs_key_passphrase([_rule(True)])


async def test_the_new_connection_test_uses_the_passphrase(
    monkeypatch: pytest.MonkeyPatch, encrypted: str
) -> None:
    seen: list[Any] = []

    async def connect(target: Any, **kwargs: Any) -> Any:
        seen.append(kwargs.get("passphrase"))
        raise TargetConnectionError("refused")

    monkeypatch.setattr(session_module, "connect", connect)
    login = _session(encrypted).login(ApplyCredentials(key_passphrase="kp-s3cret"))
    assert login.reconnect is not None
    assert await login.reconnect() == "refused"
    assert seen == ["kp-s3cret"]
