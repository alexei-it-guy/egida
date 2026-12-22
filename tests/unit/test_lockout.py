"""Anti-lockout flow for sshd changes: validate, watchdog, reload, new connection, confirm."""

from collections.abc import Awaitable, Callable
from pathlib import Path

import pytest

from egida.remediation import lockout
from egida.remediation import operations as ops
from egida.remediation.artifacts import RunRecorder, load_manifest
from egida.remediation.engine import check_undo_steps
from egida.remediation.handlers import SSHD_BEGIN, SSHD_END, set_sshd_option
from egida.remediation.models import ChangeStatus
from egida.remediation.session import ApplyError, ApplySession, Login, remediate, undo
from egida.rules.loader import load_rules
from tests.fake_linux import SSHD_CONFIG, FakeLinux, File

ROOT = Path(__file__).parents[2]
CATALOGUE = {rule.id: rule for rule in load_rules(ROOT / "data" / "rules")}
ORIGINAL = (
    "Include /etc/ssh/sshd_config.d/*.conf\n"
    "PermitRootLogin yes\n"
    "MaxAuthTries 6\n"
    "X11Forwarding yes\n"
    "Match User backup\n"
    "    X11Forwarding yes\n"
)
RUN = "20261218T101500Z"
MAX_AUTH = CATALOGUE["ssh.max-auth-tries"]
X11 = CATALOGUE["ssh.x11-forwarding-disabled"]
ROOT_LOGIN = CATALOGUE["ssh.root-login-disabled"]
PASSWORD_AUTH = CATALOGUE["ssh.password-authentication-disabled"]

Probe = Callable[[], Awaitable[str | None]]


def server(**options: object) -> FakeLinux:
    return FakeLinux(
        {SSHD_CONFIG: File(ORIGINAL, "644")},
        uid=1000,
        sudo="nopasswd",
        **options,  # type: ignore[arg-type]
    )


def connects(host: FakeLinux, user: str = "admin", auth: str = "key") -> Probe:
    """A new connection that succeeds unless the live sshd config refuses this login."""

    async def probe() -> str | None:
        config = host.sshd_t()
        if user == "root" and config["permitrootlogin"] == "no":
            return "Permission denied"
        if auth == "password" and config["passwordauthentication"] == "no":
            return "Permission denied (publickey)"
        return None

    return probe


def refused(message: str = "Permission denied (publickey)") -> Probe:
    async def probe() -> str | None:
        return message

    return probe


async def apply(
    host: FakeLinux, rules: list, probe: Probe | None = None, **login: object
) -> ApplySession:
    return await remediate(
        host,
        rules,
        host="web01",
        apply=True,
        login=Login(reconnect=probe or connects(host), user="admin", auth="key", **login),  # type: ignore[arg-type]
    )


def statuses(session: ApplySession) -> list[ChangeStatus]:
    assert session.run is not None
    return [change.status for change in session.run.changes]


# --- editing sshd_config --------------------------------------------------------------------


def test_options_go_in_a_managed_block_at_the_top() -> None:
    first = set_sshd_option(ORIGINAL, "MaxAuthTries", "4")
    assert first.startswith(SSHD_BEGIN)
    assert first.splitlines()[2:4] == ["MaxAuthTries 4", SSHD_END]
    assert first.endswith(ORIGINAL)  # the rest is untouched
    second = set_sshd_option(first, "X11Forwarding", "no")
    third = set_sshd_option(second, "maxauthtries", "3")
    block = third.split(SSHD_END)[0]
    assert block.count("MaxAuthTries") == 0 and "maxauthtries 3" in block
    assert "X11Forwarding no" in block
    assert third.count(SSHD_BEGIN) == 1


# --- operations --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "sshd -t -f /etc/ssh/sshd_config.egida-new",
        f"tee -- /var/backups/egida/{RUN}/01-watchdog.sh",
        f"tee -- /var/backups/egida/{RUN}/01-undo-confirmed",
        f"systemd-run --unit egida-watchdog-{RUN}-01 --collect -- /bin/sh "
        f"/var/backups/egida/{RUN}/01-watchdog.sh",
        f"start-stop-daemon --start --background --make-pidfile --pidfile "
        f"/var/backups/egida/{RUN}/02-undo-watchdog.pid --exec /bin/sh -- "
        f"/var/backups/egida/{RUN}/02-undo-watchdog.sh",
        "systemctl reload ssh",
        "systemctl reload sshd",
        "rc-service sshd reload",
    ],
)
def test_anti_lockout_operations_are_allowed(command: str) -> None:
    assert ops.is_allowed(command)


@pytest.mark.parametrize(
    "command",
    [
        "sshd -t -f /tmp/evil",
        "sshd -T -f /etc/ssh/sshd_config.egida-new",
        "tee -- /var/backups/egida/watchdog.sh",
        f"tee -- /var/backups/egida/{RUN}/01-watchdog.sh.bak",
        f"systemd-run --unit evil --collect -- /bin/sh /var/backups/egida/{RUN}/01-watchdog.sh",
        f"systemd-run --unit egida-watchdog-{RUN}-01 --collect -- /bin/sh /tmp/x.sh",
        f"systemd-run --unit egida-watchdog-{RUN}-01 -- /bin/bash "
        f"/var/backups/egida/{RUN}/01-watchdog.sh",
        "start-stop-daemon --start --background --exec /bin/sh -- /tmp/x.sh",
        f"start-stop-daemon --start --background --make-pidfile --pidfile /run/sshd.pid "
        f"--exec /bin/sh -- /var/backups/egida/{RUN}/01-watchdog.sh",
        "systemctl restart ssh",
        "systemctl reload nginx",
        "systemctl stop ssh",
        "rc-service sshd stop",
        # The watchdog and its marker are not backups: no copying over them.
        f"cp -a -- /etc/ssh/sshd_config /var/backups/egida/{RUN}/01-watchdog.sh",
        f"cp -a -- /var/backups/egida/{RUN}/01-confirmed /etc/ssh/sshd_config.egida-new",
    ],
)
def test_anti_lockout_operations_reject_variants(command: str) -> None:
    assert not ops.is_allowed(command)


def test_watchdog_script_uses_only_validated_restore_steps() -> None:
    names = lockout.watchdog_names(RUN, f"/var/backups/egida/{RUN}", 1)
    with pytest.raises(lockout.LockoutError):
        lockout.watchdog_script(120, names, [ops_step("rm -rf /")])
    with pytest.raises(lockout.LockoutError, match="30-900"):
        lockout.watchdog_script(5, names, [])


def ops_step(command: str) -> "lockout.Step":
    return lockout.Step(command=command)


# --- plan ----------------------------------------------------------------------------------


async def test_changes_that_would_lock_out_this_login_are_blocked() -> None:
    host = server()
    as_root = await remediate(
        host,
        [ROOT_LOGIN],
        host="web01",
        login=Login(reconnect=connects(host, "root"), user="root", auth="key"),
    )
    assert as_root.plan[0].status == ChangeStatus.BLOCKED
    assert "logs in as root" in (as_root.plan[0].reason or "")
    host.files[SSHD_CONFIG].content += "PasswordAuthentication yes\n"
    with_password = await remediate(
        host,
        [PASSWORD_AUTH],
        host="web01",
        login=Login(reconnect=connects(host, auth="password"), user="admin", auth="password"),
    )
    assert with_password.plan[0].status == ChangeStatus.BLOCKED
    assert "password" in (with_password.plan[0].reason or "")


async def test_no_new_connection_test_means_no_ssh_change() -> None:
    host = server()
    session = await remediate(host, [MAX_AUTH], host="web01", apply=True)
    assert session.plan[0].status == ChangeStatus.BLOCKED
    assert "new-connection test" in (session.plan[0].reason or "")
    assert host.files[SSHD_CONFIG].content == ORIGINAL
    assert host.reloads == 0


async def test_unknown_init_system_cannot_host_a_watchdog() -> None:
    host = server(init="other")
    session = await apply(host, [MAX_AUTH])
    assert session.plan[0].status == ChangeStatus.BLOCKED
    assert "watchdog" in (session.plan[0].reason or "")


async def test_plan_shows_the_guard_and_the_diff() -> None:
    host = server()
    session = await remediate(
        host, [MAX_AUTH, X11], host="web01", login=Login(reconnect=connects(host), user="admin")
    )
    first, second = session.plan
    assert first.status == second.status == ChangeStatus.READY
    assert "+MaxAuthTries 4" in first.diff
    assert "+X11Forwarding no" in second.diff and "MaxAuthTries 4" in second.diff
    assert any("rolled back after 120s" in warning for warning in first.warnings)
    assert host.reloads == 0


# --- apply ---------------------------------------------------------------------------------


async def test_guarded_change_is_validated_watched_reloaded_tested_and_confirmed() -> None:
    host = server()
    session = await apply(host, [MAX_AUTH, X11])
    assert statuses(session) == [ChangeStatus.APPLIED, ChangeStatus.APPLIED]
    config = host.files[SSHD_CONFIG].content
    assert config.startswith(SSHD_BEGIN) and config.endswith(ORIGINAL)
    assert host.sshd_t()["maxauthtries"] == "4"
    assert host.sshd_t()["x11forwarding"] == "no"
    assert host.reloads == 2
    run = session.run
    assert run is not None
    script = host.files[f"{run.backup_dir}/01-watchdog.sh"].content
    assert "sleep 120" in script
    assert f"cp -a -- {run.backup_dir}/01-etc_ssh_sshd_config" in script
    assert script.rstrip().endswith("systemctl reload ssh")
    assert f"{run.backup_dir}/01-confirmed" in host.files
    order = [command.split("sudo -n -- ")[-1] for command in host.commands]

    def first(prefix: str) -> int:
        return next(i for i, command in enumerate(order) if command.startswith(prefix))

    assert first("sshd -t -f") < first("systemd-run") < first("mv -f -- /etc/ssh/sshd_config")
    assert first("mv -f -- /etc/ssh/sshd_config") < first("systemctl reload ssh")
    assert first("systemctl reload ssh") < first(f"tee -- {run.backup_dir}/01-confirmed")
    # Confirmed: the timers expire and nothing changes.
    host.fire_watchdogs()
    assert host.files[SSHD_CONFIG].content == config


async def test_failed_new_connection_is_rolled_back_at_once() -> None:
    host = server()
    session = await apply(host, [MAX_AUTH], refused())
    assert statuses(session) == [ChangeStatus.ROLLED_BACK]
    assert session.run is not None
    assert "new SSH connection failed" in (session.run.changes[0].error or "")
    assert host.files[SSHD_CONFIG].content == ORIGINAL
    assert host.reloads == 2
    host.fire_watchdogs()  # stood down: no third reload
    assert host.reloads == 2


async def test_a_config_sshd_rejects_never_goes_live() -> None:
    host = server(failing=("sshd -t",))
    session = await apply(host, [MAX_AUTH])
    assert statuses(session) == [ChangeStatus.FAILED]
    assert session.run is not None
    assert "sshd rejected" in (session.run.changes[0].error or "")
    assert host.files[SSHD_CONFIG].content == ORIGINAL
    assert not any(path.endswith(ops.STAGING_SUFFIX) for path in host.files)
    assert host.reloads == 0 and host.watchdogs == []


async def test_when_undo_fails_the_watchdog_restores_the_config() -> None:
    host = server()

    async def lost() -> str | None:
        host.failing = ("cp -a -- /var/backups/egida/",)
        return "Connection refused"

    session = await apply(host, [MAX_AUTH], lost)
    assert statuses(session) == [ChangeStatus.UNDO_FAILED]
    assert session.run is not None
    assert "watchdog restores" in (session.run.changes[0].error or "")
    assert f"{session.run.backup_dir}/01-confirmed" not in host.files
    host.fire_watchdogs()
    assert host.files[SSHD_CONFIG].content == ORIGINAL


async def test_a_watchdog_that_fired_first_is_detected() -> None:
    host = server()
    host.fire_before_confirm = True
    session = await apply(host, [MAX_AUTH])
    assert statuses(session) == [ChangeStatus.ROLLED_BACK]
    assert session.run is not None
    assert "watchdog restored" in (session.run.changes[0].error or "")
    assert host.files[SSHD_CONFIG].content == ORIGINAL


async def test_a_slow_change_is_undone_instead_of_racing_the_watchdog(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ticks = iter([0.0, 200.0])
    monkeypatch.setattr(lockout, "clock", lambda: next(ticks))
    host = server()
    session = await apply(host, [MAX_AUTH])
    assert statuses(session) == [ChangeStatus.ROLLED_BACK]
    assert host.files[SSHD_CONFIG].content == ORIGINAL


async def test_openrc_hosts_use_start_stop_daemon_and_rc_service() -> None:
    host = server(init="openrc")
    session = await apply(host, [MAX_AUTH])
    assert statuses(session) == [ChangeStatus.APPLIED]
    assert any("--make-pidfile --pidfile" in c for c in host.commands)
    assert any(c.endswith("rc-service sshd reload") for c in host.commands)


async def test_rhel_reloads_the_sshd_unit() -> None:
    host = server(ssh_unit="sshd")
    assert statuses(await apply(host, [MAX_AUTH])) == [ChangeStatus.APPLIED]
    assert any(c.endswith("systemctl reload sshd") for c in host.commands)


async def test_custom_watchdog_delay() -> None:
    host = server()
    session = await apply(host, [MAX_AUTH], watchdog_seconds=300)
    assert session.run is not None
    assert "sleep 300" in host.files[f"{session.run.backup_dir}/01-watchdog.sh"].content


# --- undo ----------------------------------------------------------------------------------


async def _applied(host: FakeLinux, tmp_path: Path) -> Path:
    recorder = RunRecorder(tmp_path)
    await remediate(
        host,
        [MAX_AUTH],
        host="web01",
        apply=True,
        recorder=recorder.record,
        login=Login(reconnect=connects(host), user="admin", auth="key"),
    )
    return tmp_path / "manifest.json"


async def test_undo_of_an_ssh_change_is_guarded_too(tmp_path: Path) -> None:
    host = server()
    run = load_manifest(await _applied(host, tmp_path))
    applied = host.files[SSHD_CONFIG].content
    with pytest.raises(ApplyError, match="new-connection test"):
        await undo(host, run)
    undone = await undo(host, run, login=Login(reconnect=connects(host), user="admin"))
    assert [change.status for change in undone.changes] == [ChangeStatus.ROLLED_BACK]
    assert host.files[SSHD_CONFIG].content == ORIGINAL
    assert f"{run.backup_dir}/01-undo-watchdog.sh" in host.files
    host.fire_watchdogs()
    assert host.files[SSHD_CONFIG].content == ORIGINAL
    assert applied != ORIGINAL


async def test_undo_that_breaks_new_connections_is_reverted(tmp_path: Path) -> None:
    host = server()
    run = load_manifest(await _applied(host, tmp_path))
    applied = host.files[SSHD_CONFIG].content
    undone = await undo(host, run, login=Login(reconnect=refused(), user="admin"))
    (change,) = undone.changes
    assert change.status == ChangeStatus.APPLIED  # still live, can be undone again
    assert "new SSH connection failed" in (change.error or "")
    assert host.files[SSHD_CONFIG].content == applied


async def test_manifests_cannot_arm_watchdogs_or_write_content(tmp_path: Path) -> None:
    host = server()
    run = load_manifest(await _applied(host, tmp_path))
    for command in (
        f"systemd-run --unit egida-watchdog-{run.run_id}-01 --collect -- /bin/sh "
        f"{run.backup_dir}/01-watchdog.sh",
        f"tee -- {run.backup_dir}/01-confirmed",
        "sshd -t -f /etc/ssh/sshd_config.egida-new",
    ):
        tampered = run.model_copy(deep=True)
        tampered.applied[0].undo[0].command = command
        with pytest.raises(ValueError, match="not an undo operation"):
            check_undo_steps(tampered)


async def test_openrc_watchdogs_of_successive_changes_do_not_collide() -> None:
    host = server(init="openrc")
    session = await apply(host, [MAX_AUTH, X11])
    assert statuses(session) == [ChangeStatus.APPLIED, ChangeStatus.APPLIED]
    assert session.run is not None
    assert f"{session.run.backup_dir}/02-watchdog.pid" in host.files
