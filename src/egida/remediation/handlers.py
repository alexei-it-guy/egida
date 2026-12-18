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
        set_now = Step(command=ops.operation("sysctl", "-w", f"{key}={value}"))
        restore_now = Step(command=ops.operation("sysctl", "-w", f"{key}={runtime}"))
        if before is not None:
            prepared = _rewrite(ctx, change, ops.SYSCTL_FILE, before, after)
            prepared.steps.append(set_now)
            prepared.undo.append(restore_now)
            return prepared
        staging = ops.SYSCTL_FILE + ops.STAGING_SUFFIX
        return Prepared(
            steps=[
                Step(command=ops.operation("tee", "--", staging), stdin=after),
                Step(command=ops.operation("chmod", "0644", "--", staging)),
                Step(command=ops.operation("mv", "-f", "--", staging, ops.SYSCTL_FILE)),
                set_now,
            ],
            undo=[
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


HANDLERS: dict[str, FixHandler] = {
    handler.fix_type: handler
    for handler in (FilePermissionsHandler(), SysctlHandler(), LoginDefsHandler())
}
