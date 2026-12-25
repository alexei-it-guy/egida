import json
from datetime import UTC, datetime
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
from egida.remediation.artifacts import RunRecorder, load_manifest
from egida.remediation.models import ApplyRun, ChangeStatus, PlannedChange
from egida.rules.catalogue import select_rules
from egida.tui.app import EgidaApp
from egida.tui.audit import AuditScreen, command_line
from egida.tui.connect import ConnectScreen
from egida.tui.dialogs import ApplyAuthDialog, ApplyResultDialog, PlanDialog, RunsDialog
from egida.tui.session import (
    ApplyCredentials,
    AuditSession,
    ConnectionSettings,
    ConsoleExecutor,
    RecentServer,
    RecentStore,
    parse_settings,
)
from egida.tui.theme import counted
from tests.fake_linux import FakeLinux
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


@pytest.fixture(autouse=True)
def _private_runs_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Tests that leave runs_dir out record under tmp_path, never in the user's real
    %LOCALAPPDATA%/EGIDA/runs."""
    runs = tmp_path / "default-runs"
    monkeypatch.setitem(EgidaApp.__init__.__kwdefaults__, "runs_dir", runs)
    monkeypatch.setattr(AuditSession.__init__, "__defaults__", (runs,))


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


def _linux(**options: Any) -> FakeLinux:
    """A Debian host with ASLR off (kernel.aslr-enabled fails) and sudo with a password."""
    return FakeLinux(
        sysctl={"kernel.randomize_va_space": "0"},
        uid=1000,
        sudo="password",
        sudo_password="sudo-secret",
        **options,
    )


@pytest.fixture
def linux(monkeypatch: pytest.MonkeyPatch, calls: _Calls) -> FakeLinux:
    """Every connection, the audit's and the anti-lockout probe's, reaches one host."""
    host = _linux()

    async def connect(target: Any, *, allow_agent: bool = True, password: str | None = None):
        calls.connect.append({"target": target, "allow_agent": allow_agent, "password": password})
        return host

    monkeypatch.setattr(session_module, "connect", connect)
    return host


async def _mark_aslr(pilot: Pilot[None], app: EgidaApp) -> AuditScreen:
    screen = await _connected_app(pilot, app)
    table = screen.query_one("#rules", DataTable)
    table.focus()
    table.move_cursor(row=table.get_row_index("kernel.aslr-enabled"))
    await pilot.press("space")
    assert screen.selected == {"kernel.aslr-enabled"}
    return screen


async def _give_sudo(app: EgidaApp, pilot: Pilot[None], password: str = "sudo-secret") -> None:
    assert isinstance(app.screen, ApplyAuthDialog)
    assert not app.screen.query("#ssh-password")
    app.screen.query_one("#sudo-password", Input).value = password
    app.screen.query_one("#confirm", Button).press()
    await _settle(app, pilot)


async def test_only_failed_rules_can_be_marked(calls: _Calls) -> None:
    app = EgidaApp(root=ROOT, recents=RecentStore(None))
    async with app.run_test(size=(140, 45)) as pilot:
        screen = await _connected_app(pilot, app)
        table = screen.query_one("#rules", DataTable)
        table.focus()
        for index in range(table.row_count):
            table.move_cursor(row=index)
            await pilot.press("space")
        assert screen.selected == {"kernel.aslr-enabled"}


async def test_cancelling_the_credentials_changes_nothing(linux: FakeLinux) -> None:
    app = EgidaApp(root=ROOT, recents=RecentStore(None))
    async with app.run_test(size=(140, 45)) as pilot:
        await _mark_aslr(pilot, app)
        await pilot.press("a")
        await pilot.pause()
        assert isinstance(app.screen, ApplyAuthDialog)
        await pilot.press("escape")
        await pilot.pause()
        assert isinstance(app.screen, AuditScreen)
        assert linux.sysctl["kernel.randomize_va_space"] == "0"


async def test_plan_then_apply_changes_the_host_and_records_the_run(
    linux: FakeLinux, tmp_path: Path
) -> None:
    app = EgidaApp(root=ROOT, recents=RecentStore(None), runs_dir=tmp_path)
    async with app.run_test(size=(140, 45)) as pilot:
        screen = await _mark_aslr(pilot, app)
        await pilot.press("a")
        await pilot.pause()
        await _give_sudo(app, pilot)

        dialog = app.screen
        assert isinstance(dialog, PlanDialog)
        (change,) = dialog.plan
        assert change.status == ChangeStatus.READY
        assert "kernel.randomize_va_space: 0 -> 2" in change.diff
        assert linux.sysctl["kernel.randomize_va_space"] == "0"  # planning changes nothing
        assert "0 -> 2" in str(screen.query_one("#diff-view", Static).content)

        dialog.query_one("#apply-now", Button).press()
        await _settle(app, pilot)
        assert isinstance(app.screen, ApplyResultDialog)
        assert linux.sysctl["kernel.randomize_va_space"] == "2"
        run = screen.session.last_run
        assert run is not None and run.changes[0].status == ChangeStatus.APPLIED
        directory = screen.session.last_run_dir
        assert directory is not None and (directory / "manifest.json").is_file()
        assert (directory / "rollback.sh").is_file()

        app.screen.query_one("#cancel", Button).press()
        await _settle(app, pilot)
        assert isinstance(app.screen, AuditScreen)
        result = screen.session.result_for("kernel.aslr-enabled")
        assert result is not None and result.status.value == "PASS"
        console = "\n".join(line.plain for line in app.console_lines)
        assert "sysctl -w kernel.randomize_va_space=2" in console
        assert "sudo-secret" not in console
        assert "sudo-secret" not in (directory / "manifest.json").read_text()


async def test_plan_dialog_with_long_diffs_fits_a_small_terminal() -> None:
    diff = "".join(f"+line {n}\n" for n in range(200))
    plan = [
        PlannedChange(
            index=n,
            rule_id=f"x.rule-{n}",
            title="x",
            fix_type="sysctl",
            target="kernel.x",
            status=ChangeStatus.READY,
            diff=diff,
        )
        for n in range(1, 13)
    ]
    app = EgidaApp(root=ROOT, recents=RecentStore(None))
    async with app.run_test(size=(80, 24)) as pilot:
        app.push_screen(PlanDialog(plan, "admin@web01"))
        await pilot.pause()
        button = app.screen.query_one("#apply-now", Button).region
        assert button.height > 0 and button.bottom <= 24 and button.right <= 80


async def _apply_aslr(app: EgidaApp, pilot: Pilot[None]) -> AuditScreen:
    screen = await _mark_aslr(pilot, app)
    await pilot.press("a")
    await pilot.pause()
    await _give_sudo(app, pilot)
    assert isinstance(app.screen, PlanDialog)
    app.screen.query_one("#apply-now", Button).press()
    await _settle(app, pilot)
    assert isinstance(app.screen, ApplyResultDialog)
    return screen


async def _give_undo_sudo(app: EgidaApp, pilot: Pilot[None]) -> None:
    # The dialog may still be composing on a slow runner: wait for its button.
    for _ in range(50):
        if isinstance(app.screen, ApplyAuthDialog) and app.screen.query("#confirm"):
            break
        await pilot.pause()
    assert isinstance(app.screen, ApplyAuthDialog) and app.screen.undo
    app.screen.query_one("#sudo-password", Input).value = "sudo-secret"
    app.screen.query_one("#confirm", Button).press()
    await _settle(app, pilot)


async def test_undo_now_after_apply_restores_the_host(linux: FakeLinux, tmp_path: Path) -> None:
    app = EgidaApp(root=ROOT, recents=RecentStore(None), runs_dir=tmp_path)
    async with app.run_test(size=(140, 45)) as pilot:
        screen = await _apply_aslr(app, pilot)
        assert linux.sysctl["kernel.randomize_va_space"] == "2"
        app.screen.query_one("#undo-now", Button).press()
        await _settle(app, pilot)
        await _give_undo_sudo(app, pilot)

        result = app.screen
        assert isinstance(result, ApplyResultDialog) and result.undo
        assert [c.status for c in result.run.changes] == [ChangeStatus.ROLLED_BACK]
        assert linux.sysctl["kernel.randomize_va_space"] == "0"
        assert not result.query("#undo-now")
        manifest = load_manifest(screen.session.last_run_dir / "manifest.json")  # type: ignore[operator]
        assert manifest.applied == []  # the record says there is nothing left to undo

        result.query_one("#cancel", Button).press()
        await _settle(app, pilot)
        aslr = screen.session.result_for("kernel.aslr-enabled")
        assert aslr is not None and aslr.status.value == "FAIL"
        console = "\n".join(line.plain for line in app.console_lines)
        assert "deshacer kernel.aslr-enabled: rolled-back" in console
        assert "sudo-secret" not in console


def _fail_record_from_now(monkeypatch: pytest.MonkeyPatch, *, when_applied: bool) -> None:
    """Make every later record write fail (only once a change is applied, if asked)."""
    real_write = RunRecorder._write

    def write(self: RunRecorder, run: ApplyRun, local_files: dict[str, Any]) -> None:
        if when_applied and not run.applied:
            real_write(self, run, local_files)
            return
        raise PermissionError(13, "Access is denied")

    monkeypatch.setattr(RunRecorder, "_write", write)


async def test_a_record_failing_after_a_change_still_shows_it(
    linux: FakeLinux, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _fail_record_from_now(monkeypatch, when_applied=True)
    app = EgidaApp(root=ROOT, recents=RecentStore(None), runs_dir=tmp_path)
    async with app.run_test(size=(140, 45)) as pilot:
        await _mark_aslr(pilot, app)
        await pilot.press("a")
        await pilot.pause()
        await _give_sudo(app, pilot)
        assert isinstance(app.screen, PlanDialog)
        app.screen.query_one("#apply-now", Button).press()
        await _settle(app, pilot)

        assert isinstance(app.screen, AuditScreen)  # no result dialog offering an undo
        console = "\n".join(line.plain for line in app.console_lines)
        assert "kernel.aslr-enabled: applied" in console
        assert "1 change(s) are applied on the server (kernel.aslr-enabled)" in console
        assert "Registro local" not in str(app.screen.query_one("#backups-view", Static).content)
    assert linux.sysctl["kernel.randomize_va_space"] == "2"


async def test_an_undo_whose_record_fails_still_shows_what_it_did(
    linux: FakeLinux, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    app = EgidaApp(root=ROOT, recents=RecentStore(None), runs_dir=tmp_path)
    async with app.run_test(size=(140, 45)) as pilot:
        await _apply_aslr(app, pilot)
        _fail_record_from_now(monkeypatch, when_applied=False)
        app.screen.query_one("#undo-now", Button).press()
        await _settle(app, pilot)
        await _give_undo_sudo(app, pilot)

        assert isinstance(app.screen, AuditScreen)
        console = "\n".join(line.plain for line in app.console_lines)
        assert "deshacer kernel.aslr-enabled: rolled-back" in console
        assert "The undo reverted 1 change(s) on the server (kernel.aslr-enabled)" in console
    assert linux.sysctl["kernel.randomize_va_space"] == "0"


async def test_undo_key_lists_this_hosts_runs_and_undoes_one(
    linux: FakeLinux, tmp_path: Path
) -> None:
    app = EgidaApp(root=ROOT, recents=RecentStore(None), runs_dir=tmp_path)
    async with app.run_test(size=(140, 45)) as pilot:
        screen = await _apply_aslr(app, pilot)
        app.screen.query_one("#cancel", Button).press()
        await _settle(app, pilot)
        assert isinstance(app.screen, AuditScreen)

        await pilot.press("u")
        await _settle(app, pilot)
        dialog = app.screen
        assert isinstance(dialog, RunsDialog)
        assert [recorded.applied for recorded in dialog.runs] == [1]
        assert "kernel.aslr-enabled" in str(dialog.query_one("#run-changes", Static).content)
        dialog.query_one("#undo", Button).press()
        await _settle(app, pilot)
        await _give_undo_sudo(app, pilot)
        assert isinstance(app.screen, ApplyResultDialog)
        assert linux.sysctl["kernel.randomize_va_space"] == "0"
        app.screen.query_one("#cancel", Button).press()
        await _settle(app, pilot)

        await pilot.press("u")
        await _settle(app, pilot)
        dialog = app.screen
        assert isinstance(dialog, RunsDialog)
        assert dialog.query_one("#undo", Button).disabled  # nothing left to undo
        assert screen.session.recorded_runs()[0].applied == 0


async def test_undo_with_no_recorded_runs_offers_nothing(calls: _Calls, tmp_path: Path) -> None:
    app = EgidaApp(root=ROOT, recents=RecentStore(None), runs_dir=tmp_path)
    async with app.run_test(size=(140, 45)) as pilot:
        await _connected_app(pilot, app)
        await pilot.press("u")
        await _settle(app, pilot)
        assert isinstance(app.screen, RunsDialog)
        assert not app.screen.query("#undo")
        assert "No hay ejecuciones" in str(app.screen.query_one(Static).content)


async def test_undo_refuses_a_run_from_another_host_key(linux: FakeLinux, tmp_path: Path) -> None:
    app = EgidaApp(root=ROOT, recents=RecentStore(None), runs_dir=tmp_path)
    async with app.run_test(size=(140, 45)) as pilot:
        screen = await _apply_aslr(app, pilot)
        app.screen.query_one("#cancel", Button).press()
        await _settle(app, pilot)
        linux.host_key_fingerprint = "ssh-ed25519 SHA256:another-server"
        screen.session.executor.host_key_fingerprint = linux.host_key_fingerprint  # type: ignore[union-attr]
        await pilot.press("u")
        await _settle(app, pilot)
        app.screen.query_one("#undo", Button).press()
        await _settle(app, pilot)
        await _give_undo_sudo(app, pilot)
        assert isinstance(app.screen, AuditScreen)
        assert linux.sysctl["kernel.randomize_va_space"] == "2"  # nothing undone
        console = "\n".join(line.plain for line in app.console_lines)
        assert "No se pudo deshacer" in console and "different host key" in console


def test_undo_needs_the_ssh_password_only_for_live_ssh_changes(tmp_path: Path) -> None:
    from egida.remediation.models import AppliedChange, ApplyRun

    def run(*ssh: bool) -> ApplyRun:
        return ApplyRun(
            run_id="20261222T120000Z",
            host="web01",
            started_at=datetime(2026, 12, 22, tzinfo=UTC),
            backup_dir="/var/backups/egida/20261222T120000Z",
            changes=[
                AppliedChange(
                    index=n,
                    rule_id=f"x.{n}",
                    title="x",
                    fix_type="sshd_option" if flag else "sysctl",
                    target="x",
                    status=ChangeStatus.APPLIED,
                    affects_ssh=flag,
                )
                for n, flag in enumerate(ssh, start=1)
            ],
        )

    password = AuditSession(
        ConnectionSettings(host="web01", user="admin", auth="password"), ROOT, print, tmp_path
    )
    agent = AuditSession(
        ConnectionSettings(host="web01", user="admin", auth="agent"), ROOT, print, tmp_path
    )
    assert password.undo_needs_ssh_password(run(False, True))
    assert not password.undo_needs_ssh_password(run(False, False))
    assert not agent.undo_needs_ssh_password(run(True))


def test_counts_agree_with_the_noun() -> None:
    assert counted(1, "cambio", "cambios") == "1 cambio"
    assert counted(0, "cambio", "cambios") == "0 cambios"
    assert counted(3, "afecta", "afectan") == "3 afectan"


async def test_plan_dialog_keeps_the_ssh_column_visible_and_agrees_in_number() -> None:
    plan = [
        PlannedChange(
            index=1,
            rule_id="ssh.max-auth-tries",
            title="x",
            fix_type="sshd_option",
            target="/etc/ssh/sshd_config MaxAuthTries " + "x" * 80,
            status=ChangeStatus.READY,
            affects_ssh=True,
        )
    ]
    app = EgidaApp(root=ROOT, recents=RecentStore(None))
    async with app.run_test(size=(100, 30)) as pilot:
        app.push_screen(PlanDialog(plan, "admin@web01"))
        await pilot.pause()
        table = app.screen.query_one("#plan", DataTable)
        labels = [column.label.plain for column in table.ordered_columns]
        assert labels == ["#", "Regla", "Estado", "SSH", "Objetivo"]
        before_target = table.ordered_columns[: labels.index("SSH") + 1]
        shown = sum(column.get_render_width(table) for column in before_target)
        assert shown <= table.size.width  # only the target, last, may be cut
        summary = str(app.screen.query_one(Static).content)
        assert "1 de 1 cambio listo" in summary and "1 afecta al acceso SSH" in summary
        assert str(app.screen.query_one("#apply-now", Button).label) == "Aplicar 1 cambio"


async def test_apply_stops_before_planning_when_the_run_cannot_be_recorded(
    linux: FakeLinux, tmp_path: Path
) -> None:
    taken = tmp_path / "runs-is-a-file"
    taken.write_text("", encoding="utf-8")
    app = EgidaApp(root=ROOT, recents=RecentStore(None), runs_dir=taken)
    async with app.run_test(size=(140, 45)) as pilot:
        await _mark_aslr(pilot, app)
        before = len(linux.commands)
        await pilot.press("a")
        await pilot.pause()
        await _give_sudo(app, pilot)
        assert isinstance(app.screen, AuditScreen)  # no plan was offered
        console = "\n".join(line.plain for line in app.console_lines)
        assert "cannot write the local run record" in console
        assert "Nothing was changed on the server" in console
    assert linux.commands[before:] == []  # not even the read-only plan ran
    assert linux.sysctl["kernel.randomize_va_space"] == "0"


async def test_simulation_shows_the_plan_and_cannot_apply(linux: FakeLinux) -> None:
    app = EgidaApp(root=ROOT, recents=RecentStore(None))
    async with app.run_test(size=(140, 45)) as pilot:
        await _mark_aslr(pilot, app)
        await pilot.press("d")
        await pilot.pause()
        await _give_sudo(app, pilot)
        assert isinstance(app.screen, PlanDialog)
        assert not app.screen.query("#apply-now")
        await pilot.press("escape")
        await pilot.pause()
    assert linux.sysctl["kernel.randomize_va_space"] == "0"
    assert not [command for command in linux.commands if "sysctl -w" in command]


async def test_a_plan_that_changed_on_the_host_is_not_applied(linux: FakeLinux) -> None:
    app = EgidaApp(root=ROOT, recents=RecentStore(None))
    async with app.run_test(size=(140, 45)) as pilot:
        await _mark_aslr(pilot, app)
        await pilot.press("a")
        await pilot.pause()
        await _give_sudo(app, pilot)
        assert isinstance(app.screen, PlanDialog)
        linux.sysctl["kernel.randomize_va_space"] = "1"  # someone changed it meanwhile
        app.screen.query_one("#apply-now", Button).press()
        await _settle(app, pilot)
        dialog = app.screen
        assert isinstance(dialog, PlanDialog)  # the new plan, to review again
        assert "kernel.randomize_va_space: 1 -> 2" in dialog.plan[0].diff
    assert linux.sysctl["kernel.randomize_va_space"] == "1"
    assert not [command for command in linux.commands if "sysctl -w" in command]


async def test_a_wrong_sudo_password_plans_nothing(linux: FakeLinux) -> None:
    app = EgidaApp(root=ROOT, recents=RecentStore(None))
    async with app.run_test(size=(140, 45)) as pilot:
        await _mark_aslr(pilot, app)
        await pilot.press("a")
        await pilot.pause()
        await _give_sudo(app, pilot, password="wrong")
        assert isinstance(app.screen, AuditScreen)
        console = "\n".join(line.plain for line in app.console_lines)
        assert "El plan no pudo calcularse" in console and "sudo" in console
        assert "wrong" not in console


async def test_password_logins_reuse_the_ssh_password_only_for_the_reconnect_test(
    calls: _Calls,
) -> None:
    settings = ConnectionSettings(host="web01", user="admin", auth="password")
    session = AuditSession(settings, ROOT, lambda _command, _result: None)
    rules = {rule.id: rule for rule in select_rules(ROOT, "strict")}
    assert session.needs_ssh_password([rules["ssh.max-auth-tries"]])
    assert not session.needs_ssh_password([rules["kernel.aslr-enabled"]])
    credentials = ApplyCredentials(sudo_password="s", ssh_password="ssh-secret")
    assert "ssh-secret" not in repr(credentials)
    login = session.login(credentials)
    assert login.auth == "password" and login.user == "admin"
    assert login.reconnect is not None
    assert await login.reconnect() is None
    assert calls.connect[-1]["password"] == "ssh-secret"
    assert "ssh-secret" not in repr(session.__dict__)


async def test_password_login_with_an_ssh_rule_asks_for_the_ssh_password() -> None:
    app = EgidaApp(root=ROOT, recents=RecentStore(None))
    async with app.run_test(size=(120, 40)) as pilot:
        results: list[ApplyCredentials | None] = []
        app.push_screen(ApplyAuthDialog("admin@web01", sudo=False, ssh=True), results.append)
        await pilot.pause()
        app.screen.query_one("#confirm", Button).press()
        await pilot.pause()
        error = str(app.screen.query_one("#dialog-error", Static).content)
        assert "contraseña SSH" in error
        app.screen.query_one("#ssh-password", Input).value = "ssh-secret"
        app.screen.query_one("#confirm", Button).press()
        await pilot.pause()
    assert results == [ApplyCredentials(sudo_password=None, ssh_password="ssh-secret")]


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
