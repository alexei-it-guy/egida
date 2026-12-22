"""service_state fixes: stop and disable a listed service, and undo only what changed."""

from pathlib import Path

import pytest

from egida.remediation import operations as ops
from egida.remediation.artifacts import RunRecorder, load_manifest
from egida.remediation.engine import check_undo_steps
from egida.remediation.handlers import HANDLERS, FixError
from egida.remediation.models import ChangeStatus, PlannedChange
from egida.remediation.session import remediate, undo
from egida.rules.loader import load_rules
from tests.fake_linux import FakeLinux, Unit
from tests.fakes import make_rule

ROOT = Path(__file__).parents[2]
CATALOGUE = {rule.id: rule for rule in load_rules(ROOT / "data" / "rules")}
CUPS = CATALOGUE["services.cups-disabled"]
AVAHI = CATALOGUE["services.avahi-disabled"]
#: The Alpine variant of the CUPS check, for the fake host (which reports Debian).
CUPS_OPENRC = make_rule(
    "services.cups-disabled",
    check={
        "command": "rc-service cupsd status",
        "parse": "raw",
        "ok_exit_codes": [0, 1, 3],
        "expect": {"operator": "not_contains", "value": "started"},
    },
    fix=CUPS.fix,
)


def cups_host(**units: Unit) -> FakeLinux:
    defaults = {"cups.socket": Unit(), "cups.path": Unit(), "cups.service": Unit()}
    return FakeLinux(units={**defaults, **units})


def change(params: dict[str, object]) -> PlannedChange:
    return PlannedChange(
        index=1,
        rule_id="x",
        title="x",
        fix_type="service_state",
        target="",
        params=params,
        status=ChangeStatus.READY,
    )


# --- operations -----------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "systemctl stop cups.socket",
        "systemctl stop cups.socket cups.path cups.service",
        "systemctl disable avahi-daemon.socket avahi-daemon.service",
        "systemctl disable cups.path",
        "systemctl start avahi-daemon.service",
        "systemctl enable rpcbind.socket",
        "rc-service cupsd stop",
        "rc-service avahi-daemon start",
        "rc-update del rpcbind default",
        "rc-update add cupsd boot",
    ],
)
def test_service_operations_accept_listed_services(command: str) -> None:
    assert ops.is_allowed(command)


@pytest.mark.parametrize(
    "command",
    [
        "systemctl stop ssh",
        "systemctl stop sshd.service",
        "systemctl disable ssh.socket",
        "systemctl stop systemd-networkd.service",
        "systemctl stop cups",
        "systemctl stop cups.socket ssh.service",
        "systemctl stop cups.socket cups.path cups.service rpcbind.socket",
        "systemctl mask cups.service",
        "systemctl disable --now cups.service",
        "systemctl stop cups.service;reboot",
        "systemctl stop cups.*",
        "systemctl start --user cups.service",
        "rc-service sshd stop",
        "rc-service networking stop",
        "rc-service cupsd restart",
        "rc-update del sshd default",
        "rc-update del cupsd ../default",
        "rc-update -u",
    ],
)
def test_service_operations_reject_everything_else(command: str) -> None:
    assert not ops.is_allowed(command)


def test_no_listed_service_is_one_the_session_depends_on() -> None:
    names = {unit.split(".")[0] for s in ops.SERVICES.values() for unit in s.systemd}
    names |= {s.openrc for s in ops.SERVICES.values()}
    assert not names & {"ssh", "sshd", "networking", "systemd-networkd", "NetworkManager"}


@pytest.mark.parametrize(
    "params",
    [
        {"unit": "sshd", "state": "disabled"},
        {"unit": "cups.service", "state": "disabled"},
        {"unit": "cups", "state": "enabled"},
        {"unit": "cups", "state": "masked"},
        {"unit": "cups"},
    ],
)
def test_handler_refuses_unlisted_services_and_other_states(params: dict[str, object]) -> None:
    with pytest.raises(FixError):
        HANDLERS["service_state"]._params(change(params))  # type: ignore[attr-defined]


# --- systemd --------------------------------------------------------------------------


async def test_plan_shows_each_unit_without_writing() -> None:
    host = cups_host()
    (planned,) = (await remediate(host, [CUPS], host="web01")).plan
    assert planned.status == ChangeStatus.READY
    assert planned.target == "cups"
    assert "cups.socket: enabled, active -> disabled, inactive" in planned.diff
    assert "cups.service: enabled, active -> disabled, inactive" in planned.diff
    assert all(not ops.is_allowed(command.split(" ", 1)[-1]) for command in host.commands)
    assert all(unit.active for unit in host.units.values())


async def test_apply_stops_all_units_in_one_transaction_then_undo_restores(
    tmp_path: Path,
) -> None:
    host = cups_host()
    recorder = RunRecorder(tmp_path)
    session = await remediate(host, [CUPS], host="web01", apply=True, recorder=recorder.record)
    assert session.run is not None
    (applied,) = session.run.changes
    # The fake cancels a socket stopped on its own while its service runs (as Debian does
    # with avahi) and restarts a service whose socket lives: only one transaction passes.
    assert applied.status == ChangeStatus.APPLIED, applied.error
    stops = [command for command in host.commands if "systemctl stop" in command]
    assert [command.split("systemctl ", 1)[1] for command in stops] == [
        "stop cups.socket cups.path cups.service"
    ]
    assert applied.verification == "PASS"
    assert {(unit.enabled, unit.active) for unit in host.units.values()} == {("disabled", False)}
    undone = await undo(host, load_manifest(tmp_path / "manifest.json"))
    assert [c.status for c in undone.changes] == [ChangeStatus.ROLLED_BACK]
    assert {(unit.enabled, unit.active) for unit in host.units.values()} == {("enabled", True)}


async def test_undo_restores_only_what_the_fix_changed(tmp_path: Path) -> None:
    host = FakeLinux(
        units={
            "avahi-daemon.socket": Unit(enabled="disabled", active=False),
            "avahi-daemon.service": Unit(),
        }
    )
    recorder = RunRecorder(tmp_path)
    await remediate(host, [AVAHI], host="web01", apply=True, recorder=recorder.record)
    (applied,) = load_manifest(tmp_path / "manifest.json").applied
    assert [step.command for step in applied.undo] == [
        "systemctl start avahi-daemon.service",
        "systemctl enable avahi-daemon.service",
    ]
    await undo(host, load_manifest(tmp_path / "manifest.json"))
    socket = host.units["avahi-daemon.socket"]
    assert (socket.enabled, socket.active) == ("disabled", False)


def test_the_fake_cancels_a_socket_stopped_alone_like_debian() -> None:
    host = FakeLinux(units={"avahi-daemon.socket": Unit(), "avahi-daemon.service": Unit()})
    result = host._systemctl("stop", ["avahi-daemon.socket"])
    assert result.return_code != 0 and "canceled" in result.stderr


async def test_static_units_are_stopped_but_not_disabled() -> None:
    host = FakeLinux(units={"cups.service": Unit(enabled="static")})
    session = await remediate(host, [CUPS], host="web01", apply=True)
    assert session.run is not None
    (applied,) = session.run.changes
    assert applied.status == ChangeStatus.APPLIED
    assert [step.command for step in applied.undo] == ["systemctl start cups.service"]
    assert host.units["cups.service"].enabled == "static"


async def test_missing_service_is_blocked() -> None:
    rule = CUPS.model_copy(
        update={"check": make_rule(expect={"operator": "equals", "value": "never"}).check}
    )
    host = FakeLinux(sysctl={"kernel.randomize_va_space": "2"})
    (planned,) = (await remediate(host, [rule], host="web01")).plan
    assert planned.status == ChangeStatus.BLOCKED
    assert "no cups.service unit" in (planned.reason or "")


async def test_a_failed_stop_is_undone() -> None:
    host = cups_host()
    host.failing = ("systemctl stop",)
    session = await remediate(host, [CUPS], host="web01", apply=True)
    assert session.run is not None
    (applied,) = session.run.changes
    assert applied.status == ChangeStatus.FAILED
    assert {(unit.enabled, unit.active) for unit in host.units.values()} == {("enabled", True)}


async def test_undo_manifest_may_only_touch_its_own_service(tmp_path: Path) -> None:
    host = cups_host()
    recorder = RunRecorder(tmp_path)
    await remediate(host, [CUPS], host="web01", apply=True, recorder=recorder.record)
    run = load_manifest(tmp_path / "manifest.json")
    check_undo_steps(run)
    other = run.model_copy(deep=True)
    other.applied[0].undo[0].command = "systemctl start rpcbind.socket"
    with pytest.raises(ValueError, match="another service"):
        check_undo_steps(other)
    mixed = run.model_copy(deep=True)
    mixed.applied[0].undo[0].command = "systemctl start cups.socket rpcbind.socket"
    with pytest.raises(ValueError, match="another service"):
        check_undo_steps(mixed)
    retargeted = run.model_copy(deep=True)
    retargeted.applied[0].fix_type = "file_permissions"
    with pytest.raises(ValueError, match="another service"):
        check_undo_steps(retargeted)


# --- OpenRC ---------------------------------------------------------------------------


async def test_openrc_removes_runlevels_and_stops_then_undo_restores(tmp_path: Path) -> None:
    host = FakeLinux(init="openrc", units={"cupsd": Unit(runlevels=["boot", "default"])})
    recorder = RunRecorder(tmp_path)
    session = await remediate(
        host, [CUPS_OPENRC], host="web01", apply=True, recorder=recorder.record
    )
    assert session.run is not None
    (applied,) = session.run.changes
    assert applied.status == ChangeStatus.APPLIED, applied.error
    assert "cupsd: boot default, started -> no runlevel, stopped" in applied.diff
    assert host.units["cupsd"].runlevels == [] and not host.units["cupsd"].active
    await undo(host, load_manifest(tmp_path / "manifest.json"))
    assert sorted(host.units["cupsd"].runlevels) == ["boot", "default"]
    assert host.units["cupsd"].active
