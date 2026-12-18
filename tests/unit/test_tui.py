import json
from pathlib import Path
from typing import Any

import pytest
from textual import events
from textual.pilot import Pilot
from textual.widgets import Button, DataTable, Input, RadioButton, Static

import egida.tui.session as session_module
from egida.core.exceptions import TargetConnectionError
from egida.core.models import PrivilegeMode
from egida.execution.base import ExecutionResult
from egida.execution.ssh import HostKeyProbe
from egida.tui.app import EgidaApp
from egida.tui.audit import AuditScreen, command_line
from egida.tui.connect import ConnectScreen
from egida.tui.dialogs import PlanDialog
from egida.tui.session import (
    ConnectionSettings,
    ConsoleExecutor,
    RecentServer,
    RecentStore,
    parse_settings,
)
from tests.fakes import FakeHost, ok

ROOT = Path(__file__).parents[2]
ASLR = "cat -- /proc/sys/kernel/randomize_va_space"


class _FakeKey:
    def get_algorithm(self) -> str:
        return "ssh-ed25519"

    def get_fingerprint(self, _hash: str) -> str:
        return "SHA256:fake"


class _Calls:
    def __init__(self) -> None:
        self.connect: list[dict[str, Any]] = []
        self.enroll: list[dict[str, Any]] = []


@pytest.fixture
def calls(monkeypatch: pytest.MonkeyPatch) -> _Calls:
    """Replace host-key enrollment and the SSH connection with a fake Debian host."""
    recorded = _Calls()

    async def enroll(**kwargs: Any) -> bool:
        recorded.enroll.append(kwargs)
        return True

    async def connect(target: Any, *, allow_agent: bool = True, password: str | None = None):
        recorded.connect.append(
            {"target": target, "allow_agent": allow_agent, "password": password}
        )
        return FakeHost({ASLR: ok("0\n")})

    monkeypatch.setattr(session_module, "enroll_unknown_host_keys", enroll)
    monkeypatch.setattr(session_module, "connect", connect)
    return recorded


async def _settle(app: EgidaApp, pilot: Pilot[None]) -> None:
    for _ in range(6):
        await app.workers.wait_for_complete()
        await pilot.pause()


def _fill(app: EgidaApp, *, auth: str = "agent", password: str = "") -> None:
    screen = app.screen
    screen.query_one("#host", Input).value = "web01"
    screen.query_one("#user", Input).value = "auditor"
    screen.query_one(f"#auth-{auth}", RadioButton).value = True
    if password:
        screen.query_one("#password", Input).value = password


async def _connected_app(pilot: Pilot[None], app: EgidaApp) -> AuditScreen:
    _fill(app)
    await pilot.pause()
    app.screen.query_one("#connect", Button).press()
    await _settle(app, pilot)
    assert isinstance(app.screen, AuditScreen)
    return app.screen


# --------------------------------------------------------------------------- settings


def _settings(**overrides: Any) -> ConnectionSettings:
    values: dict[str, Any] = {
        "host": "web01",
        "port": "22",
        "user": "auditor",
        "auth": "agent",
        "key_filename": "",
        "proxy_jump": "",
        "privilege_mode": PrivilegeMode.STANDARD_USER,
        "authorize": False,
        "profile": "recommended",
        "has_password": False,
    }
    values.update(overrides)
    return parse_settings(**values)


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"host": " "}, "host"),
        ({"user": ""}, "usuario"),
        ({"port": "70000"}, "puerto"),
        ({"port": "ssh"}, "puerto"),
        ({"host": "root@web01"}, "@"),
        ({"auth": "key", "key_filename": ""}, "clave"),
        ({"auth": "key", "key_filename": "missing-key-file"}, "No existe"),
        ({"auth": "password"}, "contraseña"),
        ({"proxy_jump": "bastion"}, "jump host"),
    ],
)
def test_connection_form_rejects_invalid_input(overrides: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        _settings(**overrides)


def test_authorization_requires_an_elevation_mode(tmp_path: Path) -> None:
    key = tmp_path / "id_ed25519"
    key.write_text("key", encoding="utf-8")
    assert _settings(authorize=True).authorize is False
    settings = _settings(
        authorize=True,
        privilege_mode=PrivilegeMode.SUDO_ON_DEMAND,
        auth="key",
        key_filename=str(key),
    )
    assert settings.authorize is True
    assert settings.allow_agent is False
    assert settings.target().key_filename == str(key)


def test_agent_and_password_never_send_a_key_file() -> None:
    assert _settings(auth="agent").target().key_filename is None
    password = _settings(auth="password", has_password=True)
    assert password.allow_agent is False
    assert password.target().key_filename is None


# --------------------------------------------------------------------------- console


async def test_console_reports_commands_without_output_or_stdin() -> None:
    seen: list[tuple[str, ExecutionResult]] = []
    host = FakeHost({ASLR: ok("2\n")})
    executor = ConsoleExecutor(host, lambda command, result: seen.append((command, result)))

    await executor.run(f"env LC_ALL=C LANG=C PATH=/usr/bin {ASLR}", stdin="sudo-secret\n")

    assert seen[0][0].endswith(ASLR)
    line = command_line(*seen[0]).plain
    assert ASLR in line
    assert "sudo-secret" not in line
    assert "2" not in line.split(ASLR)[1]


def test_console_line_describes_unavailable_and_timed_out_commands() -> None:
    missing = ExecutionResult(command="x", return_code=127, command_missing=True)
    timeout = ExecutionResult(command="x", timed_out=True)
    assert "no disponible" in command_line("x", missing).plain
    assert "tiempo agotado" in command_line("x", timeout).plain


# --------------------------------------------------------------------------- recent servers


def test_recent_store_round_trip_keeps_no_credentials(tmp_path: Path) -> None:
    path = tmp_path / "EGIDA" / "recent-servers.json"
    store = RecentStore(path)
    for index in range(25):
        store.record(RecentServer(host=f"10.0.0.{index}", user="auditor", score=index))
    store.record(RecentServer(host="10.0.0.3", user="auditor", name="db", score=99))

    servers = store.load()
    assert len(servers) == 20
    assert servers[0].name == "db"
    assert [server.key for server in servers].count("auditor@10.0.0.3:22") == 1
    stored = json.loads(path.read_text(encoding="utf-8"))
    assert set(stored[0]) == {
        "host",
        "user",
        "port",
        "name",
        "os",
        "proxy_jump",
        "last_audit",
        "score",
    }


def test_corrupt_recent_store_is_ignored(tmp_path: Path) -> None:
    path = tmp_path / "recent-servers.json"
    path.write_text("{not json", encoding="utf-8")
    assert RecentStore(path).load() == []


# --------------------------------------------------------------------------- screens


async def test_connect_screen_renders_form_and_recent_servers() -> None:
    recents = RecentStore(None)
    recents.record(RecentServer(host="10.0.0.15", user="deploy", name="db-01", score=88))
    app = EgidaApp(root=ROOT, recents=recents)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        assert isinstance(app.screen, ConnectScreen)
        table = app.screen.query_one("#recent", DataTable)
        assert table.row_count == 1
        table.focus()
        await pilot.press("enter")
        await pilot.pause()
        assert app.screen.query_one("#host", Input).value == "10.0.0.15"
        assert app.screen.query_one("#user", Input).value == "deploy"


async def test_password_auth_shows_masked_field_only_when_selected() -> None:
    app = EgidaApp(root=ROOT, recents=RecentStore(None))
    async with app.run_test(size=(120, 40)) as pilot:
        password = app.screen.query_one("#password", Input)
        assert password.password
        assert not password.display
        app.screen.query_one("#auth-password", RadioButton).value = True
        await pilot.pause()
        assert password.display
        assert not app.screen.query_one("#key", Input).display


async def test_host_fields_turn_the_keypad_decimal_comma_into_a_dot() -> None:
    app = EgidaApp(root=ROOT, recents=RecentStore(None))
    async with app.run_test(size=(120, 40)) as pilot:
        host = app.screen.query_one("#host", Input)
        host.focus()
        await pilot.press("1", "9", "2", "comma", "1", "6", "8", "full_stop", "1")
        assert host.value == "192.168.1"
        jump = app.screen.query_one("#proxy-jump", Input)
        jump.focus()
        await pilot.pause()
        jump.post_message(events.Paste("ops@10,0,0,1"))
        await pilot.pause()
        assert jump.value == "ops@10.0.0.1"
        user = app.screen.query_one("#user", Input)
        user.focus()
        await pilot.press("a", "comma")
        assert user.value == "a,"


async def test_connect_runs_audit_and_drops_the_password(calls: _Calls) -> None:
    recents = RecentStore(None)
    app = EgidaApp(root=ROOT, recents=recents)
    async with app.run_test(size=(140, 45)) as pilot:
        _fill(app, auth="password", password="ssh-secret")
        await pilot.pause()
        app.screen.query_one("#connect", Button).press()
        await _settle(app, pilot)

        assert calls.connect[0]["password"] == "ssh-secret"
        assert calls.connect[0]["allow_agent"] is False
        assert calls.enroll[0]["host"] == "web01"
        screen = app.screen
        assert isinstance(screen, AuditScreen)
        assert screen.session.report is not None
        assert screen.query_one("#rules", DataTable).row_count == len(screen.session.rules)
        console = "\n".join(line.plain for line in app.console_lines)
        assert ASLR in console
        assert "ssh-secret" not in console
        assert "ssh-secret" not in repr(screen.session.settings)
        assert [server.key for server in recents.load()] == ["auditor@web01:22"]
        stored = recents.load()[0]
        assert stored.os.startswith("Debian")

        await pilot.press("n")
        await _settle(app, pilot)
        assert isinstance(app.screen, ConnectScreen)
        assert app.screen.query_one("#password", Input).value == ""
        assert app.session is None


async def test_cancelling_unknown_host_key_sends_no_credentials(
    monkeypatch: pytest.MonkeyPatch, calls: _Calls
) -> None:
    async def enroll(**kwargs: Any) -> bool:
        probe = HostKeyProbe("web01", "192.0.2.10", 22, _FakeKey())
        return bool(await kwargs["confirm"](probe))

    monkeypatch.setattr(session_module, "enroll_unknown_host_keys", enroll)
    app = EgidaApp(root=ROOT, recents=RecentStore(None))
    async with app.run_test(size=(120, 40)) as pilot:
        _fill(app)
        await pilot.pause()
        app.screen.query_one("#connect", Button).press()
        await pilot.pause()
        await pilot.pause()
        assert app.screen.__class__.__name__ == "HostKeyDialog"
        assert "SHA256:fake" in str(app.screen.query_one(Static).content)
        await pilot.click("#cancel-host-key")
        await _settle(app, pilot)
        assert isinstance(app.screen, ConnectScreen)
        assert calls.connect == []
        status = str(app.screen.query_one("#connect-status", Static).content)
        assert "ni se enviaron credenciales" in status


async def test_connection_errors_never_show_the_password(
    monkeypatch: pytest.MonkeyPatch, calls: _Calls
) -> None:
    async def broken(*_args: Any, **_kwargs: Any) -> Any:
        raise TargetConnectionError("authentication failed for auditor@web01")

    async def crashes(*_args: Any, **_kwargs: Any) -> Any:
        raise KeyError("ssh-secret")

    app = EgidaApp(root=ROOT, recents=RecentStore(None))
    async with app.run_test(size=(120, 40)) as pilot:
        for failure, expected in ((broken, "authentication failed"), (crashes, "KeyError")):
            monkeypatch.setattr(session_module, "connect", failure)
            _fill(app, auth="password", password="ssh-secret")
            await pilot.pause()
            app.screen.query_one("#connect", Button).press()
            await _settle(app, pilot)
            assert isinstance(app.screen, ConnectScreen)
            status = str(app.screen.query_one("#connect-status", Static).content)
            assert expected in status
            assert "ssh-secret" not in status
            assert not app.screen.query_one("#connect", Button).disabled


async def test_only_failed_rules_can_be_marked_and_plan_cannot_apply(calls: _Calls) -> None:
    app = EgidaApp(root=ROOT, recents=RecentStore(None))
    async with app.run_test(size=(140, 45)) as pilot:
        screen = await _connected_app(pilot, app)
        table = screen.query_one("#rules", DataTable)
        table.focus()
        failing = "kernel.aslr-enabled"
        for index in range(table.row_count):
            table.move_cursor(row=index)
            await pilot.press("space")
        assert screen.selected == {failing}

        await pilot.press("a")
        await pilot.pause()
        assert isinstance(app.screen, PlanDialog)
        assert app.screen.query_one("#apply-now", Button).disabled
        await pilot.press("escape")
        await pilot.pause()
        assert isinstance(app.screen, AuditScreen)


async def test_filter_and_category_narrow_the_rule_table(calls: _Calls) -> None:
    app = EgidaApp(root=ROOT, recents=RecentStore(None))
    async with app.run_test(size=(140, 45)) as pilot:
        screen = await _connected_app(pilot, app)
        table = screen.query_one("#rules", DataTable)
        total = table.row_count
        await pilot.press("f")  # failing only
        assert [str(key.value) for key in table.rows] == ["kernel.aslr-enabled"]
        for _ in range(4):
            await pilot.press("f")
        assert table.row_count == total
        screen.category = "ssh"
        screen.refresh_table()
        assert {str(key.value).split(".")[0] for key in table.rows} == {"ssh"}


async def test_export_writes_the_report_in_the_working_directory(
    calls: _Calls, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    app = EgidaApp(root=ROOT, recents=RecentStore(None))
    async with app.run_test(size=(140, 45)) as pilot:
        screen = await _connected_app(pilot, app)
        await pilot.press("e")
        await pilot.pause()
        app.screen.query_one("#report-path", Input).value = "informe.json"
        app.screen.query_one("#report-format").value = "json"  # type: ignore[attr-defined]
        await pilot.pause()
        app.screen.query_one("#report-path", Input).value = "informe.json"
        app.screen.query_one("#confirm", Button).press()
        await pilot.pause()
        report = json.loads((tmp_path / "informe.json").read_text(encoding="utf-8"))
        assert report["target"]["host"] == "web01"
        assert screen.exported


async def test_sudoers_allowlist_is_saved_with_unix_line_endings(
    calls: _Calls, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    app = EgidaApp(root=ROOT, recents=RecentStore(None))
    async with app.run_test(size=(140, 45)) as pilot:
        await _connected_app(pilot, app)
        await pilot.press("s")
        await pilot.pause()
        app.screen.query_one("#sudoers-path", Input).value = "egida.sudoers"
        app.screen.query_one("#confirm", Button).press()
        await pilot.pause()
        data = (tmp_path / "egida.sudoers").read_bytes()
        assert b"auditor" in data
        assert b"\r\n" not in data


@pytest.mark.parametrize("size", [(80, 24), (178, 50)])
async def test_audit_layout_fits_small_and_large_terminals(
    calls: _Calls, size: tuple[int, int]
) -> None:
    app = EgidaApp(root=ROOT, recents=RecentStore(None))
    async with app.run_test(size=size) as pilot:
        screen = await _connected_app(pilot, app)
        regions = {
            name: screen.query_one(name).region
            for name in ("#score", "#cats", "#rules", "#bottom", "#right", "#actions")
        }
        for name, region in regions.items():
            assert region.height > 0, name
            assert region.right <= size[0], name
            assert region.bottom <= size[1], name
        assert regions["#cats"].right <= regions["#rules"].x
        assert regions["#rules"].right <= regions["#right"].x
