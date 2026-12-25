"""System tests on real lab hosts: audit, apply, verify, undo and the anti-lockout flow.

Run with ``EGIDA_LAB=FEDORA pytest tests/system`` (read-only), adding
``EGIDA_LAB_CHANGES=1`` for the tests that change the host. Every changing test snapshots
the files and kernel values it may touch and asserts the host ends exactly as it began.
"""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import pytest

from egida.core.models import PrivilegeMode, ResultStatus
from egida.core.orchestrator import run_audit
from egida.execution.base import Executor
from egida.remediation import operations as ops
from egida.remediation.artifacts import RunRecorder, load_manifest
from egida.remediation.handlers import live_mount_options
from egida.remediation.lockout import LockoutError, Reconnect, ssh_unit
from egida.remediation.models import ChangeStatus
from egida.remediation.session import Login, authorized_context, remediate, undo
from egida.rules.catalogue import select_rules
from tests.system.conftest import ROOT, LabTarget

pytestmark = pytest.mark.lab

STRICT = select_rules(ROOT, "strict")
BY_ID = {rule.id: rule for rule in STRICT}
REVERSIBLE = [
    "kernel.kptr-restricted",
    "kernel.dmesg-restricted",
    "network.icmp-redirects-ignored",
    "users.password-max-days",
    "users.password-min-days",
    "filesystem.crontab-permissions",
    "ssh.max-auth-tries",
    "ssh.x11-forwarding-disabled",
    "services.avahi-disabled",
    "services.cups-disabled",
    "filesystem.tmp-nosuid-nodev",
    "filesystem.dev-shm-nosuid-nodev",
    "filesystem.tmp-noexec",
    "filesystem.dev-shm-noexec",
]
SSH_RULES = ["ssh.max-auth-tries", "ssh.x11-forwarding-disabled"]
LIVE = {ChangeStatus.APPLIED, ChangeStatus.UNDO_FAILED}
DONE = {ChangeStatus.APPLIED}
SAFE_OUTCOMES = {ChangeStatus.APPLIED, ChangeStatus.FAILED}
#: ``systemd-detect-virt`` names of container managers: the host owns ``/proc/sys``.
CONTAINERS = {
    "docker", "lxc", "lxc-libvirt", "openvz", "podman", "pouch", "proot", "rkt",
    "systemd-nspawn", "wsl",
}  # fmt: skip
FILES = [ops.SSHD_CONFIG, ops.LOGIN_DEFS, ops.SYSCTL_FILE, ops.FSTAB, "/etc/crontab"]
KERNEL = ["kernel.kptr_restrict", "kernel.dmesg_restrict", "net.ipv4.conf.all.accept_redirects"]


@asynccontextmanager
async def connected(lab: LabTarget) -> AsyncIterator[Executor]:
    executor = await lab.open()
    try:
        yield executor
    finally:
        await executor.close()


async def snapshot(lab: LabTarget, executor: Executor) -> dict[str, str | None]:
    """Content and mode of the files apply mode may touch, and the kernel values."""
    ctx, manager, _level = await authorized_context(
        executor, lab.target.host, True, lab.reader, Login()
    )
    try:
        state: dict[str, str | None] = {}
        for path in FILES:
            state[path] = await ctx.read_file(path)
            mode = await ctx.read(f"stat -c %a -- {path}")
            state[f"{path} mode"] = mode.stdout.strip() if mode.return_code == 0 else None
        for key in KERNEL:
            state[key] = (await ctx.read(f"sysctl -n {key}")).stdout.strip()
        mounts = (await ctx.read("cat -- /proc/mounts")).stdout
        for path in sorted(ops.MOUNT_POINTS):
            options = live_mount_options(mounts, path)
            state[f"{path} mount"] = ",".join(sorted(options)) if options else None
        if ctx.facts.init_system == "openrc":
            state["rc-update"] = (await ctx.read("rc-update show")).stdout
        for service in ops.SERVICES.values():
            if ctx.facts.init_system == "openrc":
                status = await ctx.read(f"rc-service {service.openrc} status")
                state[service.openrc] = status.stdout.strip()
                continue
            for unit in service.systemd:
                enabled = await ctx.read(f"systemctl is-enabled {unit}")
                active = await ctx.read(f"systemctl is-active {unit}")
                state[unit] = f"{enabled.stdout.strip()} {active.stdout.strip()}"
        return state
    finally:
        manager.close()


async def require_disposable(lab: LabTarget, executor: Executor) -> None:
    """Fail before any change on bare metal (``systemd-detect-virt`` says ``none``).

    A lab IP that points at the hypervisor (often the network's .1) would otherwise apply
    and undo fixes on the machine that runs the VMs.
    """
    ctx, manager, _level = await authorized_context(
        executor, lab.target.host, True, lab.reader, Login()
    )
    manager.close()
    if ctx.facts.virtualization == "none" and not lab.bare_metal_allowed:
        pytest.fail(
            f"{lab.name} ({lab.target.host}, {ctx.facts.hostname}) is bare metal, not a "
            "disposable VM: refusing to change it. Point the lab at a VM, or set "
            "EGIDA_LAB_BARE_METAL=1 if this machine may be changed."
        )


async def kernel_writable(lab: LabTarget, executor: Executor) -> bool:
    """False only where kernel fixes may fail: a container, or virtualization unknown."""
    ctx, manager, _level = await authorized_context(
        executor, lab.target.host, True, lab.reader, Login()
    )
    manager.close()
    virtualization = ctx.facts.virtualization
    return virtualization is not None and virtualization not in CONTAINERS


async def failing(lab: LabTarget, executor: Executor, rule_ids: list[str]) -> list[str]:
    session = await remediate(
        executor,
        [BY_ID[rule_id] for rule_id in rule_ids],
        host=lab.target.host,
        prompt=True,
        password_reader=lab.reader,
        login=lab.login(),
    )
    return [change.rule_id for change in session.plan if change.status == ChangeStatus.READY]


async def test_strict_audit_has_no_engine_errors(lab: LabTarget) -> None:
    async with connected(lab) as executor:
        report = await run_audit(
            lab.target,
            STRICT,
            executor,
            privilege_mode=PrivilegeMode.SUDO_ON_DEMAND,
            authorize=True,
            prompt=lab.password is not None,
            password_reader=lab.reader,
        )
    errors = [f"{r.rule_id}: {r.error}" for r in report.results if r.status == ResultStatus.ERROR]
    assert not errors, "\n".join(errors)
    assert report.distribution


async def test_anti_lockout_finds_the_sshd_unit(lab: LabTarget) -> None:
    """A known init system and an active sshd unit to reload (ssh on Debian, sshd on RHEL)."""
    async with connected(lab) as executor:
        ctx, manager, _level = await authorized_context(
            executor, lab.target.host, True, lab.reader, Login()
        )
        try:
            unit = await ssh_unit(ctx)
        except LockoutError as exc:
            pytest.fail(f"init system {ctx.facts.init_system}: {exc}")
        finally:
            manager.close()
    assert ctx.facts.init_system in {"systemd", "openrc"}
    assert unit in {"ssh", "sshd"}


async def test_apply_then_undo_leaves_the_host_as_found(
    lab: LabTarget, changes: None, tmp_path: Path
) -> None:
    async with connected(lab) as executor:
        await require_disposable(lab, executor)
        before = await snapshot(lab, executor)
        strict = await kernel_writable(lab, executor)
        ready = await failing(lab, executor, REVERSIBLE)
        if not ready:
            pytest.skip("every reversible rule already passes on this host")
        recorder = RunRecorder(tmp_path)
        session = await remediate(
            executor,
            [BY_ID[rule_id] for rule_id in ready],
            host=lab.target.host,
            apply=True,
            prompt=True,
            password_reader=lab.reader,
            recorder=recorder.record,
            login=lab.login(),
        )
        assert session.run is not None
        outcome = {c.rule_id: (c.status, c.error) for c in session.run.changes}
        try:
            # FAILED means nothing changed: accepted only where /proc/sys may be read-only.
            allowed = DONE if strict else SAFE_OUTCOMES
            assert {status for status, _ in outcome.values()} <= allowed, outcome
            applied = [rule_id for rule_id, (status, _) in outcome.items() if status in DONE]
            assert applied, outcome
            again = await remediate(
                executor,
                [BY_ID[rule_id] for rule_id in applied],
                host=lab.target.host,
                prompt=True,
                password_reader=lab.reader,
                login=lab.login(),
            )
            assert again.plan == [], "rules still failing after apply"
        finally:
            undone = await undo(
                executor,
                load_manifest(tmp_path / "manifest.json"),
                prompt=True,
                password_reader=lab.reader,
                login=lab.login(),
            )
        left = [c.rule_id for c in undone.changes if c.status in LIVE]
        assert not left, f"undo left changes live: {left}"
        after = await snapshot(lab, executor)
    assert after == before


async def _ssh_rule(lab: LabTarget, executor: Executor) -> str:
    ready = await failing(lab, executor, SSH_RULES)
    if not ready:
        pytest.skip("the SSH rules used here already pass on this host")
    return ready[0]


async def test_refused_new_connection_rolls_ssh_back(lab: LabTarget, changes: None) -> None:
    async def refused() -> str | None:
        return "simulated: new connection refused"

    async with connected(lab) as executor:
        await require_disposable(lab, executor)
        before = await snapshot(lab, executor)
        rule_id = await _ssh_rule(lab, executor)
        session = await remediate(
            executor,
            [BY_ID[rule_id]],
            host=lab.target.host,
            apply=True,
            prompt=True,
            password_reader=lab.reader,
            login=lab.login(refused),
        )
        assert session.run is not None
        (change,) = session.run.changes
        assert change.status == ChangeStatus.ROLLED_BACK, change.error
        assert await snapshot(lab, executor) == before
    assert await lab.reconnect()() is None, "sshd must still accept new connections"


async def test_watchdog_restores_sshd_config_on_its_own(lab: LabTarget, changes: None) -> None:
    seconds = 30

    async def outlive_the_watchdog() -> str | None:
        await asyncio.sleep(seconds + 15)
        return None

    reconnect: Reconnect = outlive_the_watchdog
    async with connected(lab) as executor:
        await require_disposable(lab, executor)
        before = await snapshot(lab, executor)
        rule_id = await _ssh_rule(lab, executor)
        session = await remediate(
            executor,
            [BY_ID[rule_id]],
            host=lab.target.host,
            apply=True,
            prompt=True,
            password_reader=lab.reader,
            login=lab.login(reconnect, seconds),
        )
        assert session.run is not None
        (change,) = session.run.changes
        # By the time EGIDA verifies, the watchdog has restored and reloaded sshd.
        assert change.status == ChangeStatus.ROLLED_BACK, change.error
        assert change.verification == "FAIL", change.error
        assert await snapshot(lab, executor) == before
    assert await lab.reconnect()() is None, "sshd must still accept new connections"
