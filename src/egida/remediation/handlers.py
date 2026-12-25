"""Typed fix handlers.

A handler turns a rule's ``fix`` parameters into a preview (``plan``) and, at apply time,
into concrete steps read from the live host (``prepare``): the backup, the write steps and
the undo steps. Handlers validate every parameter themselves, read only through the audit
whitelist and write only through :mod:`egida.remediation.operations`.
"""

import difflib
import re
from dataclasses import dataclass, field
from typing import Protocol

from egida.core.models import TargetFacts
from egida.execution.base import ExecutionResult, Executor
from egida.remediation import operations as ops
from egida.remediation.lockout import (
    DEFAULT_WATCHDOG_SECONDS,
    Guard,
    LockoutError,
    Reconnect,
    build_guard,
    reload_step,
    ssh_unit,
    watchdog_names,
)
from egida.remediation.models import Backup, ChangeStatus, PlannedChange, Step
from egida.rules import whitelist

READ_TIMEOUT = 15.0
#: Only the sticky bit may be added (``/tmp`` to 1777); every other fix only removes bits.
ADDABLE_BITS = 0o1000
_MODE = re.compile(r"[0-7]{3,4}")
_INTEGER = re.compile(r"-?[0-9]+")
_LOGIN_DEFS_KEY = re.compile(r"[A-Z][A-Z0-9_]*")
_LOGIN_DEFS_VALUE = re.compile(r"[A-Za-z0-9_.-]+")
SYSCTL_HEADER = "# Managed by EGIDA: kernel hardening applied with `egida apply`.\n"


class FixError(Exception):
    """The fix cannot be planned or prepared on this host; the message says why."""


@dataclass
class FixContext:
    executor: Executor
    facts: TargetFacts
    run_id: str
    #: Content of managed files after the changes planned so far (preview only).
    preview: dict[str, str | None] = field(default_factory=dict)
    #: New-connection test for the anti-lockout flow; None blocks every SSH change.
    reconnect: Reconnect | None = None
    #: How the workstation logs in, to refuse changes that would lock that login out.
    login_user: str | None = None
    login_auth: str | None = None
    watchdog_seconds: int = DEFAULT_WATCHDOG_SECONDS

    @property
    def backup_dir(self) -> str:
        return f"{ops.BACKUP_ROOT}/{self.run_id}"

    async def read(self, command: str) -> ExecutionResult:
        if not whitelist.is_allowed(command):
            raise FixError(f"read command is not whitelisted: {command}")
        result = await self.executor.run(whitelist.canonical(command), timeout=READ_TIMEOUT)
        if result.timed_out or result.transport_error or result.privilege_denied:
            raise FixError(result.transport_error or result.stderr.strip() or "read failed")
        return result

    async def read_file(self, path: str) -> str | None:
        """Live content of ``path``; None when it does not exist."""
        result = await self.read(f"cat -- {path}")
        if result.return_code == 0:
            return result.stdout
        if "No such file" in result.stderr:
            return None
        raise FixError(f"cannot read {path}: {result.stderr.strip() or result.return_code}")

    async def planned_file(self, path: str) -> str | None:
        if path not in self.preview:
            self.preview[path] = await self.read_file(path)
        return self.preview[path]


@dataclass
class Prepared:
    steps: list[Step]
    undo: list[Step]
    backups: list[Backup] = field(default_factory=list)
    #: Local backup copies: file name in the run directory -> original content.
    local_files: dict[str, str] = field(default_factory=dict)
    #: Anti-lockout steps; required for every change that affects SSH.
    guard: Guard | None = None


class FixHandler(Protocol):
    fix_type: str

    async def plan(self, ctx: FixContext, change: PlannedChange) -> PlannedChange: ...

    async def prepare(self, ctx: FixContext, change: PlannedChange) -> Prepared: ...


def _text(params: dict[str, object], name: str) -> str:
    value = params.get(name)
    if not isinstance(value, str | int) or isinstance(value, bool):
        raise FixError(f"fix parameter {name!r} is missing")
    return str(value)


def file_diff(path: str, before: str | None, after: str) -> str:
    lines = difflib.unified_diff(
        (before or "").splitlines(keepends=True),
        after.splitlines(keepends=True),
        fromfile=f"{path} (current)" if before is not None else "/dev/null",
        tofile=f"{path} (EGIDA)",
    )
    return "".join(line if line.endswith("\n") else line + "\n" for line in lines)


def backup_name(index: int, path: str) -> str:
    return f"{index:02d}-{path.strip('/').replace('/', '_')}"


def _rewrite(
    ctx: FixContext, change: PlannedChange, path: str, before: str, after: str
) -> Prepared:
    """Back up ``path`` and replace it with ``after`` through a staging copy."""
    name = backup_name(change.index, path)
    server_copy = f"{ctx.backup_dir}/{name}"
    staging = path + ops.STAGING_SUFFIX
    steps = [
        Step(
            command=ops.operation("mkdir", "-p", "-m", "0700", "--", ctx.backup_dir), mutates=False
        ),
        Step(command=ops.operation("cp", "-a", "--", path, server_copy), mutates=False),
        Step(command=ops.operation("cp", "-a", "--", path, staging)),
        Step(command=ops.operation("tee", "--", staging), stdin=after),
        Step(command=ops.operation("mv", "-f", "--", staging, path)),
    ]
    undo = [
        Step(command=ops.operation("cp", "-a", "--", server_copy, staging)),
        Step(command=ops.operation("mv", "-f", "--", staging, path)),
    ]
    return Prepared(
        steps=steps,
        undo=undo,
        backups=[Backup(path=path, server_copy=server_copy, local_copy=name)],
        local_files={name: before},
    )


class FilePermissionsHandler:
    fix_type = "file_permissions"

    @staticmethod
    def _params(change: PlannedChange) -> tuple[str, str]:
        path, mode = _text(change.params, "path"), _text(change.params, "mode")
        if not ops.PLACEHOLDERS["chmod_target"](path):
            raise FixError(f"unsafe path: {path}")
        if not ops.PLACEHOLDERS["mode"](mode):
            raise FixError(f"invalid mode (setuid/setgid bits are never set): {mode}")
        return path, mode

    @staticmethod
    async def _mode(ctx: FixContext, path: str) -> str:
        result = await ctx.read(f"stat -c %a -- {path}")
        if result.return_code != 0:
            raise FixError(f"{path} does not exist")
        current = result.stdout.strip()
        if not _MODE.fullmatch(current):
            raise FixError(f"unexpected mode for {path}: {current}")
        return current

    async def plan(self, ctx: FixContext, change: PlannedChange) -> PlannedChange:
        path, mode = self._params(change)
        current = await self._mode(ctx, path)
        old, new = int(current, 8), int(mode, 8)
        if old & 0o6000:
            raise FixError(f"{path} has setuid/setgid bits ({current}); not changed automatically")
        added = new & ~old & 0o7777 & ~ADDABLE_BITS
        update: dict[str, object] = {"target": path, "diff": f"{path}: {current} -> {mode}"}
        if added:
            return change.model_copy(
                update={
                    **update,
                    "status": ChangeStatus.BLOCKED,
                    "reason": f"would add permission bits {added:o}; fixes only tighten modes",
                }
            )
        status = ChangeStatus.NOOP if old == new else ChangeStatus.READY
        return change.model_copy(update={**update, "status": status})

    async def prepare(self, ctx: FixContext, change: PlannedChange) -> Prepared:
        path, mode = self._params(change)
        current = await self._mode(ctx, path)
        if int(current, 8) & 0o6000:
            raise FixError(f"{path} has setuid/setgid bits ({current}); not changed automatically")
        return Prepared(
            steps=[Step(command=ops.operation("chmod", mode, "--", path))],
            undo=[Step(command=ops.operation("chmod", current, "--", path))],
        )


def set_sysctl(content: str | None, key: str, value: str) -> str:
    lines = (content or SYSCTL_HEADER).splitlines()
    pattern = re.compile(rf"^\s*{re.escape(key)}\s*=")
    for position, line in enumerate(lines):
        if pattern.match(line):
            lines[position] = f"{key} = {value}"
            break
    else:
        lines.append(f"{key} = {value}")
    return "\n".join(lines) + "\n"


class SysctlHandler:
    fix_type = "sysctl"

    @staticmethod
    def _params(change: PlannedChange) -> tuple[str, str]:
        key, value = _text(change.params, "key"), _text(change.params, "value")
        if not ops.PLACEHOLDERS["sysctl_assignment"](f"{key}={value}"):
            raise FixError(f"invalid kernel parameter: {key}={value}")
        return key, value

    @staticmethod
    async def _runtime(ctx: FixContext, key: str) -> str:
        result = await ctx.read(f"sysctl -n {key}")
        current = result.stdout.strip()
        if result.return_code != 0:
            raise FixError(f"the kernel has no parameter {key}")
        if not _INTEGER.fullmatch(current):
            raise FixError(f"{key} is not a single integer ({current}); cannot undo safely")
        return current

    async def plan(self, ctx: FixContext, change: PlannedChange) -> PlannedChange:
        key, value = self._params(change)
        runtime = await self._runtime(ctx, key)
        before = await ctx.planned_file(ops.SYSCTL_FILE)
        after = set_sysctl(before, key, value)
        ctx.preview[ops.SYSCTL_FILE] = after
        diff = f"{key}: {runtime} -> {value} (now)\n" + file_diff(ops.SYSCTL_FILE, before, after)
        noop = runtime == value and before == after
        return change.model_copy(
            update={
                "target": key,
                "diff": diff,
                "status": ChangeStatus.NOOP if noop else ChangeStatus.READY,
            }
        )

    async def prepare(self, ctx: FixContext, change: PlannedChange) -> Prepared:
        key, value = self._params(change)
        runtime = await self._runtime(ctx, key)
        before = await ctx.read_file(ops.SYSCTL_FILE)
        after = set_sysctl(before, key, value)
        # The kernel first: where /proc/sys is read-only (containers) it fails before
        # anything was written, so there is nothing to undo.
        set_now = Step(command=ops.operation("sysctl", "-w", f"{key}={value}"))
        restore_now = Step(command=ops.operation("sysctl", "-w", f"{key}={runtime}"))
        if before is not None:
            prepared = _rewrite(ctx, change, ops.SYSCTL_FILE, before, after)
            prepared.steps.insert(2, set_now)  # after the backup, before staging
            prepared.undo.append(restore_now)
            return prepared
        staging = ops.SYSCTL_FILE + ops.STAGING_SUFFIX
        return Prepared(
            steps=[
                set_now,
                Step(command=ops.operation("tee", "--", staging), stdin=after),
                Step(command=ops.operation("chmod", "0644", "--", staging)),
                Step(command=ops.operation("mv", "-f", "--", staging, ops.SYSCTL_FILE)),
            ],
            undo=[
                Step(command=ops.operation("rm", "-f", "--", staging)),
                Step(command=ops.operation("rm", "-f", "--", ops.SYSCTL_FILE)),
                restore_now,
            ],
        )


def set_login_defs(content: str, key: str, value: str) -> str:
    lines = content.splitlines()
    pattern = re.compile(rf"^\s*{re.escape(key)}\s")
    for position, line in enumerate(lines):
        if pattern.match(line + " "):
            lines[position] = f"{key}\t{value}"
            break
    else:
        lines.append(f"{key}\t{value}")
    return "\n".join(lines) + "\n"


class LoginDefsHandler:
    fix_type = "login_defs"

    @staticmethod
    def _params(change: PlannedChange) -> tuple[str, str]:
        key, value = _text(change.params, "key"), _text(change.params, "value")
        if not _LOGIN_DEFS_KEY.fullmatch(key) or not _LOGIN_DEFS_VALUE.fullmatch(value):
            raise FixError(f"invalid login.defs setting: {key} {value}")
        return key, value

    async def plan(self, ctx: FixContext, change: PlannedChange) -> PlannedChange:
        key, value = self._params(change)
        before = await ctx.planned_file(ops.LOGIN_DEFS)
        if before is None:
            raise FixError(f"{ops.LOGIN_DEFS} does not exist")
        after = set_login_defs(before, key, value)
        ctx.preview[ops.LOGIN_DEFS] = after
        return change.model_copy(
            update={
                "target": f"{ops.LOGIN_DEFS} {key}",
                "diff": file_diff(ops.LOGIN_DEFS, before, after),
                "status": ChangeStatus.NOOP if before == after else ChangeStatus.READY,
            }
        )

    async def prepare(self, ctx: FixContext, change: PlannedChange) -> Prepared:
        key, value = self._params(change)
        before = await ctx.read_file(ops.LOGIN_DEFS)
        if before is None:
            raise FixError(f"{ops.LOGIN_DEFS} does not exist")
        return _rewrite(ctx, change, ops.LOGIN_DEFS, before, set_login_defs(before, key, value))


SSHD_BEGIN = "# BEGIN EGIDA: managed by egida apply. sshd keeps the first value it reads,"
SSHD_BEGIN_2 = "# so these lines win over later ones and over sshd_config.d drop-ins."
SSHD_END = "# END EGIDA"
_ALGORITHMS = r"[a-z0-9@.-]+(,[a-z0-9@.-]+)*"
SSHD_OPTIONS: dict[str, re.Pattern[str]] = {
    "PermitRootLogin": re.compile(r"no|prohibit-password|forced-commands-only"),
    "PasswordAuthentication": re.compile(r"yes|no"),
    "PermitEmptyPasswords": re.compile(r"no"),
    "MaxAuthTries": re.compile(r"[1-9]|10"),
    "X11Forwarding": re.compile(r"yes|no"),
    "Ciphers": re.compile(_ALGORITHMS),
    "MACs": re.compile(_ALGORITHMS),
    "KexAlgorithms": re.compile(_ALGORITHMS),
}


def set_sshd_option(content: str, option: str, value: str) -> str:
    """Set ``option`` in EGIDA's block at the top of sshd_config, creating the block."""
    lines = content.splitlines()
    if SSHD_BEGIN in lines and SSHD_END in lines[lines.index(SSHD_BEGIN) :]:
        start = lines.index(SSHD_BEGIN)
        end = lines.index(SSHD_END, start)
        block = [
            line
            for line in lines[start + 1 : end]
            if line != SSHD_BEGIN_2 and line.lower().split()[:1] != [option.lower()]
        ]
        block.append(f"{option} {value}")
        lines[start : end + 1] = [SSHD_BEGIN, SSHD_BEGIN_2, *block, SSHD_END]
    else:
        lines[:0] = [SSHD_BEGIN, SSHD_BEGIN_2, f"{option} {value}", SSHD_END, ""]
    return "\n".join(lines) + "\n"


class SshdOptionHandler:
    """sshd_config options, only ever through the anti-lockout flow."""

    fix_type = "sshd_option"
    guards_ssh = True

    @staticmethod
    def _params(change: PlannedChange) -> tuple[str, str]:
        option, value = _text(change.params, "option"), _text(change.params, "value")
        pattern = SSHD_OPTIONS.get(option)
        if pattern is None or not pattern.fullmatch(value):
            raise FixError(f"unsupported sshd setting: {option} {value}")
        return option, value

    @staticmethod
    def _would_lock_out(ctx: FixContext, option: str, value: str) -> str | None:
        user, auth = ctx.login_user, ctx.login_auth
        if option == "PermitRootLogin" and user == "root":
            if value in {"no", "forced-commands-only"} or auth == "password":
                return (
                    "EGIDA logs in as root: this would lock that login out. Log in as an "
                    "administrator with sudo and try again"
                )
        if option == "PasswordAuthentication" and value == "no" and auth == "password":
            return "EGIDA logs in with a password: set up a key for this account first"
        return None

    async def _check(self, ctx: FixContext, option: str, value: str) -> str:
        if reason := self._would_lock_out(ctx, option, value):
            raise FixError(reason)
        if ctx.reconnect is None:
            raise FixError("no new-connection test is available for the anti-lockout flow")
        try:
            return await ssh_unit(ctx)
        except LockoutError as exc:
            raise FixError(str(exc)) from exc

    async def plan(self, ctx: FixContext, change: PlannedChange) -> PlannedChange:
        option, value = self._params(change)
        await self._check(ctx, option, value)
        before = await ctx.planned_file(ops.SSHD_CONFIG)
        if before is None:
            raise FixError(f"{ops.SSHD_CONFIG} does not exist")
        after = set_sshd_option(before, option, value)
        ctx.preview[ops.SSHD_CONFIG] = after
        guarded = (
            f"anti-lockout: validated with sshd -t, rolled back after "
            f"{ctx.watchdog_seconds}s unless a new SSH connection succeeds"
        )
        return change.model_copy(
            update={
                "target": f"{ops.SSHD_CONFIG} {option}",
                "diff": file_diff(ops.SSHD_CONFIG, before, after),
                "status": ChangeStatus.NOOP if before == after else ChangeStatus.READY,
                "warnings": [*change.warnings, guarded],
            }
        )

    async def prepare(self, ctx: FixContext, change: PlannedChange) -> Prepared:
        option, value = self._params(change)
        unit = await self._check(ctx, option, value)
        before = await ctx.read_file(ops.SSHD_CONFIG)
        if before is None:
            raise FixError(f"{ops.SSHD_CONFIG} does not exist")
        after = set_sshd_option(before, option, value)
        prepared = _rewrite(ctx, change, ops.SSHD_CONFIG, before, after)
        staging = ops.SSHD_CONFIG + ops.STAGING_SUFFIX
        server_copy = prepared.backups[0].server_copy
        reload = reload_step(ctx, unit)
        # Staging only: nothing live changes before the guard activates the file.
        stage = [step.model_copy(update={"mutates": False}) for step in prepared.steps[:-1]]
        activate = [prepared.steps[-1], reload]
        try:
            prepared.guard = build_guard(
                ctx,
                watchdog=watchdog_names(ctx.run_id, ctx.backup_dir, change.index),
                staging=staging,
                target=ops.SSHD_CONFIG,
                restore_copy=server_copy,
                activate=activate,
                reload=reload,
                expected=after,
            )
        except LockoutError as exc:
            raise FixError(str(exc)) from exc
        prepared.steps = stage
        prepared.undo = [*prepared.undo, reload]
        return prepared


#: ``systemctl is-active`` states of a unit that is running or about to.
_RUNNING = frozenset({"active", "activating", "reloading"})


@dataclass
class _ServiceSteps:
    steps: list[Step]
    undo: list[Step]
    #: One line per unit: its state now and after the fix.
    lines: list[str]


class ServiceStateHandler:
    """Stop and disable a service from :data:`operations.SERVICES`, undoing only what changed."""

    fix_type = "service_state"

    @staticmethod
    def _params(change: PlannedChange) -> tuple[str, ops.Service]:
        name, state = _text(change.params, "unit"), _text(change.params, "state")
        service = ops.SERVICES.get(name)
        if service is None:
            raise FixError(f"{name} is not a service EGIDA may stop")
        if state != "disabled":
            raise FixError(f"unsupported service state: {state} (only disabled)")
        return name, service

    @staticmethod
    async def _systemd(ctx: FixContext, service: ops.Service) -> _ServiceSteps:
        to_disable: list[str] = []
        to_stop: list[str] = []
        lines: list[str] = []
        for unit in service.systemd:
            # A missing unit prints "not-found", or nothing on older systemd.
            enabled = ((await ctx.read(f"systemctl is-enabled {unit}")).stdout.split() or [""])[0]
            if enabled in {"", "not-found"}:
                continue
            active = ((await ctx.read(f"systemctl is-active {unit}")).stdout.split() or [""])[0]
            running = active in _RUNNING
            # Only "enabled" is disabled: static and masked units stay as they are.
            disable = enabled == "enabled"
            if disable:
                to_disable.append(unit)
            if running:
                to_stop.append(unit)
            after = f"{'disabled' if disable else enabled}, {'inactive' if running else active}"
            lines.append(f"{unit}: {enabled}, {active} -> {after}")
        if not lines:
            raise FixError(f"no {service.systemd[-1]} unit on this host")
        # One command per verb: systemd stops a service and its sockets in one transaction,
        # so neither restarts the other (a socket stopped alone gets its job cancelled).
        steps: list[Step] = []
        undo: list[Step] = []
        if to_disable:
            steps.append(Step(command=ops.operation("systemctl", "disable", *to_disable)))
            undo.append(Step(command=ops.operation("systemctl", "enable", *to_disable)))
        if to_stop:
            steps.append(Step(command=ops.operation("systemctl", "stop", *to_stop)))
            undo.insert(0, Step(command=ops.operation("systemctl", "start", *to_stop)))
        return _ServiceSteps(steps, undo, lines)

    @staticmethod
    async def _openrc(ctx: FixContext, service: ops.Service) -> _ServiceSteps:
        name = service.openrc
        runlevels: list[str] = []
        for line in (await ctx.read("rc-update show")).stdout.splitlines():
            left, separator, right = line.partition("|")
            if separator and left.strip() == name:
                runlevels = right.split()
        status = await ctx.read(f"rc-service {name} status")
        if "does not exist" in status.stderr + status.stdout:
            raise FixError(f"no {name} service on this host")
        running = "started" in status.stdout
        steps = [Step(command=ops.operation("rc-update", "del", name, rl)) for rl in runlevels]
        undo = [Step(command=ops.operation("rc-update", "add", name, rl)) for rl in runlevels]
        if running:
            steps.append(Step(command=ops.operation("rc-service", name, "stop")))
            undo.insert(0, Step(command=ops.operation("rc-service", name, "start")))
        levels = " ".join(runlevels) or "no runlevel"
        state = "started" if running else "stopped"
        return _ServiceSteps(steps, undo, [f"{name}: {levels}, {state} -> no runlevel, stopped"])

    async def _steps(self, ctx: FixContext, service: ops.Service) -> _ServiceSteps:
        if ctx.facts.init_system == "systemd":
            return await self._systemd(ctx, service)
        if ctx.facts.init_system == "openrc":
            return await self._openrc(ctx, service)
        raise FixError(f"cannot manage services with init system {ctx.facts.init_system}")

    async def plan(self, ctx: FixContext, change: PlannedChange) -> PlannedChange:
        name, service = self._params(change)
        found = await self._steps(ctx, service)
        return change.model_copy(
            update={
                "target": name,
                "diff": "\n".join(found.lines) + "\n",
                "status": ChangeStatus.READY if found.steps else ChangeStatus.NOOP,
            }
        )

    async def prepare(self, ctx: FixContext, change: PlannedChange) -> Prepared:
        _name, service = self._params(change)
        found = await self._steps(ctx, service)
        return Prepared(steps=found.steps, undo=found.undo)


def live_mount(proc_mounts: str, path: str) -> tuple[str, list[str]] | None:
    """Source and options of the mount on ``path`` from /proc/mounts (the last one wins)."""
    mount = None
    for line in proc_mounts.splitlines():
        fields = line.split()
        if len(fields) >= 4 and fields[1] == path:
            mount = fields[0], fields[3].split(",")
    return mount


def live_mount_options(proc_mounts: str, path: str) -> list[str] | None:
    """Options of the mount on ``path`` from /proc/mounts; None if it is not a mount."""
    mount = live_mount(proc_mounts, path)
    return mount[1] if mount else None


def set_mount_options(content: str, path: str, add: list[str]) -> str:
    """Add ``add`` to the options of ``path``'s /etc/fstab entry, changing nothing else."""
    lines = content.splitlines()
    found: list[int] = []
    for position, line in enumerate(lines):
        fields = line.split()
        if fields and not fields[0].startswith("#") and len(fields) >= 2 and fields[1] == path:
            found.append(position)
    if not found:
        raise FixError(
            f"/etc/fstab has no entry for {path}, so the change would not survive a reboot "
            f"(systemd often mounts {path} without one): add a line for it by hand, with "
            f"the options it has now, and run the fix again"
        )
    if len(found) > 1:
        raise FixError(f"/etc/fstab has {len(found)} entries for {path}; fix it by hand")
    line = lines[found[0]]
    spans = [match.span() for match in re.finditer(r"\S+", line)]
    if len(spans) < 4:
        raise FixError(f"the /etc/fstab entry for {path} has no options field")
    start, end = spans[3]
    opposites = {ops.MOUNT_FLAGS[flag] for flag in add}
    options = [option for option in line[start:end].split(",") if option not in opposites]
    options += [flag for flag in add if flag not in options]
    lines[found[0]] = line[:start] + ",".join(options) + line[end:]
    return "\n".join(lines) + "\n"


class MountOptionsHandler:
    """Add nosuid/nodev/noexec to /tmp or /dev/shm: remount now, keep it in /etc/fstab.

    Only an existing, separate, writable mount with its own /etc/fstab entry is changed.
    Making /tmp a new mount would hide what is in it and break open sockets, so that stays
    manual. The remount names the source and repeats the live flags: mount(8) then leaves
    the fstab entry out, so nothing but the added flags changes now (see REMOUNT_FLAGS).
    """

    fix_type = "mount_options"

    @staticmethod
    def _params(change: PlannedChange) -> tuple[str, list[str]]:
        path = _text(change.params, "path")
        add = change.params.get("add")
        if path not in ops.MOUNT_POINTS:
            raise FixError(f"{path} is not a mount point EGIDA may change")
        if (
            not isinstance(add, list)
            or not add
            or not all(isinstance(flag, str) and flag in ops.MOUNT_FLAGS for flag in add)
            or len(set(add)) != len(add)
        ):
            raise FixError(f"mount options must be some of {', '.join(ops.MOUNT_FLAGS)}")
        return path, [str(flag) for flag in add]

    @staticmethod
    async def _live(ctx: FixContext, path: str) -> tuple[str, list[str]]:
        result = await ctx.read("cat -- /proc/mounts")
        mount = live_mount(result.stdout, path) if result.return_code == 0 else None
        if mount is None:
            raise FixError(
                f"{path} is not a separate mount; making it one is a manual change "
                f"(it would hide the files in it and break open sockets)"
            )
        if "ro" in mount[1]:
            raise FixError(f"{path} is mounted read-only; EGIDA does not remount it")
        if not ops.PLACEHOLDERS["mount_source"](mount[0]):
            raise FixError(f"{path} is mounted from a source EGIDA does not pass to mount")
        return mount

    async def plan(self, ctx: FixContext, change: PlannedChange) -> PlannedChange:
        path, add = self._params(change)
        _source, live = await self._live(ctx, path)
        before = await ctx.planned_file(ops.FSTAB)
        if before is None:
            raise FixError(f"{ops.FSTAB} does not exist")
        after = set_mount_options(before, path, add)
        ctx.preview[ops.FSTAB] = after
        missing = [flag for flag in add if flag not in live]
        now = f"{path}: {','.join(live)} + {','.join(missing)} (now)\n" if missing else ""
        return change.model_copy(
            update={
                "target": path,
                "diff": now + file_diff(ops.FSTAB, before, after),
                "status": ChangeStatus.READY if missing or before != after else ChangeStatus.NOOP,
            }
        )

    async def prepare(self, ctx: FixContext, change: PlannedChange) -> Prepared:
        path, add = self._params(change)
        source, live = await self._live(ctx, path)
        before = await ctx.read_file(ops.FSTAB)
        if before is None:
            raise FixError(f"{ops.FSTAB} does not exist")
        after = set_mount_options(before, path, add)
        missing = [flag for flag in add if flag not in live]
        prepared = (
            _rewrite(ctx, change, ops.FSTAB, before, after)
            if before != after
            else Prepared(steps=[], undo=[])
        )
        if missing:
            # The live mount first: where remounting is not allowed (containers) it fails
            # before /etc/fstab changes, so there is nothing to undo. The undo puts back
            # exactly the flags the mount had.
            kept = [flag for flag in live if flag in ops.REMOUNT_FLAGS]
            prepared.steps.insert(0, Step(command=_remount(source, path, [*kept, *missing])))
            prepared.undo.append(Step(command=_remount(source, path, kept)))
        return prepared


def _remount(source: str, path: str, flags: list[str]) -> str:
    return ops.operation("mount", "-o", ",".join(["remount", "rw", *flags]), source, path)


HANDLERS: dict[str, FixHandler] = {
    handler.fix_type: handler
    for handler in (
        FilePermissionsHandler(),
        SysctlHandler(),
        LoginDefsHandler(),
        SshdOptionHandler(),
        ServiceStateHandler(),
        MountOptionsHandler(),
    )
}
