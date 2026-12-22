"""Plan, apply, verify and undo fixes on one connected host.

Every change runs as: back up, apply, verify by re-running the rule's own audit check,
and undo automatically unless the rule now passes. A change flagged ``affects_ssh`` runs
only through the anti-lockout flow (:mod:`egida.remediation.lockout`): it is blocked unless
its handler guards SSH, and fails unless the handler returned a guard.
"""

from collections.abc import Callable
from datetime import UTC, datetime

from egida.core.engine import evaluate
from egida.core.models import AuditResult, AuditRule, PrivilegeLevel, ResultStatus
from egida.remediation import operations as ops
from egida.remediation.handlers import HANDLERS, FixContext, FixError, Prepared, backup_name
from egida.remediation.lockout import (
    GuardedOutcome,
    LockoutError,
    build_guard,
    run_guarded,
    watchdog_names,
)
from egida.remediation.models import AppliedChange, ApplyRun, ChangeStatus, PlannedChange, Step
from egida.remediation.steps import run_all, run_step

ANTI_LOCKOUT_REASON = (
    "this fix type affects SSH and has no anti-lockout flow (rollback watchdog and "
    "new-connection test); it is never applied"
)

#: Called after every change with the run so far and new local backup copies.
Recorder = Callable[[ApplyRun, dict[str, str]], None]


def new_run_id(now: datetime | None = None) -> str:
    return (now or datetime.now(UTC)).strftime("%Y%m%dT%H%M%SZ")


async def plan_fixes(
    rules: list[AuditRule], results: list[AuditResult], ctx: FixContext
) -> list[PlannedChange]:
    """One planned change per failing rule, in catalogue order."""
    failing = {result.rule_id for result in results if result.status == ResultStatus.FAIL}
    plan: list[PlannedChange] = []
    for rule in rules:
        if rule.id not in failing:
            continue
        fix = rule.fix or {}
        change = PlannedChange(
            index=len(plan) + 1,
            rule_id=rule.id,
            title=rule.title,
            fix_type=str(fix.get("type", "")),
            target="",
            params=dict(fix.get("params") or {}),
            status=ChangeStatus.READY,
            affects_ssh=bool(rule.flags.get("affects_ssh")),
        )
        if rule.conflicts_with_roles:
            change.warnings.append("breaks hosts acting as " + ", ".join(rule.conflicts_with_roles))
        plan.append(await _plan_one(change, ctx))
    return plan


async def _plan_one(change: PlannedChange, ctx: FixContext) -> PlannedChange:
    if not change.fix_type:
        return _with(change, ChangeStatus.UNSUPPORTED, "the rule has no automatic fix")
    handler = HANDLERS.get(change.fix_type)
    if handler is None:
        return _with(
            change, ChangeStatus.UNSUPPORTED, f"no handler for {change.fix_type} fixes yet"
        )
    # Checked before the handler runs, so no fix type can bypass it.
    if change.affects_ssh and not getattr(handler, "guards_ssh", False):
        return _with(change, ChangeStatus.BLOCKED, ANTI_LOCKOUT_REASON)
    try:
        return await handler.plan(ctx, change)
    except (FixError, ValueError) as exc:
        return _with(change, ChangeStatus.BLOCKED, str(exc))


def _with(change: PlannedChange, status: ChangeStatus, reason: str) -> PlannedChange:
    return change.model_copy(update={"status": status, "reason": reason})


async def apply_plan(
    plan: list[PlannedChange],
    rules: list[AuditRule],
    ctx: FixContext,
    *,
    host: str,
    level: PrivilegeLevel,
    recorder: Recorder | None = None,
) -> ApplyRun:
    """Apply every READY change in order; never stops a later change on an earlier failure."""
    by_id = {rule.id: rule for rule in rules}
    run = ApplyRun(
        run_id=ctx.run_id,
        host=host,
        host_key_fingerprint=ctx.executor.host_key_fingerprint,
        started_at=datetime.now(UTC),
        backup_dir=ctx.backup_dir,
    )
    record = recorder or (lambda _run, _files: None)
    record(run, {})
    for change in plan:
        applied = AppliedChange(**change.model_dump())
        run.changes.append(applied)
        if change.status != ChangeStatus.READY:
            continue
        local_files = await _apply_one(applied, by_id[change.rule_id], ctx, level)
        record(run, local_files)
    run.finished_at = datetime.now(UTC)
    record(run, {})
    return run


async def _apply_one(
    change: AppliedChange, rule: AuditRule, ctx: FixContext, level: PrivilegeLevel
) -> dict[str, str]:
    try:
        prepared: Prepared = await HANDLERS[change.fix_type].prepare(ctx, change)
    except (FixError, ValueError) as exc:
        change.status, change.error = ChangeStatus.FAILED, str(exc)
        return {}
    change.undo, change.backups = prepared.undo, prepared.backups
    if change.affects_ssh:
        await _apply_guarded(change, rule, ctx, level, prepared)
        return prepared.local_files
    mutated = False
    error: str | None = None
    for step in prepared.steps:
        error = await run_step(ctx.executor, step)
        if error:
            break
        # Every mutating operation is atomic (mv, chmod, sysctl -w, cp): a step that
        # failed changed nothing, so only completed ones call for an undo.
        mutated = mutated or step.mutates
    if error is None:
        verdict = await evaluate(rule, ctx.executor, level, ctx.facts)
        change.verification = verdict.status.value
        if verdict.status == ResultStatus.PASS:
            change.status = ChangeStatus.APPLIED
            return prepared.local_files
        error = f"verification returned {verdict.status.value}"
        outcome = ChangeStatus.ROLLED_BACK
    else:
        outcome = ChangeStatus.FAILED
    change.error = error
    if not mutated:
        change.status = ChangeStatus.FAILED
        return prepared.local_files
    undo_error = await run_all(ctx.executor, prepared.undo)
    if undo_error:
        change.status = ChangeStatus.UNDO_FAILED
        change.error = f"{error}; undo failed: {undo_error}"
    else:
        change.status = outcome
    return prepared.local_files


GUARDED_STATUS = {
    "applied": ChangeStatus.APPLIED,
    "failed": ChangeStatus.FAILED,
    "rolled-back": ChangeStatus.ROLLED_BACK,
    "undo-failed": ChangeStatus.UNDO_FAILED,
}


async def _apply_guarded(
    change: AppliedChange,
    rule: AuditRule,
    ctx: FixContext,
    level: PrivilegeLevel,
    prepared: Prepared,
) -> None:
    if prepared.guard is None:
        change.status, change.error = ChangeStatus.FAILED, ANTI_LOCKOUT_REASON
        return

    async def verify() -> str | None:
        verdict = await evaluate(rule, ctx.executor, level, ctx.facts)
        change.verification = verdict.status.value
        if verdict.status == ResultStatus.PASS:
            return None
        return f"verification returned {verdict.status.value}"

    outcome = await run_guarded(ctx, prepared.steps, prepared.guard, prepared.undo, verify)
    change.status, change.error = GUARDED_STATUS[outcome.status], outcome.error


def check_undo_steps(run: ApplyRun) -> None:
    """Refuse a manifest whose undo steps are not allowed or point at another run."""
    for change in run.applied:
        # Only a service_state change may start or enable anything, and only its own units.
        service = ops.SERVICES.get(change.target) if change.fix_type == "service_state" else None
        units = {*service.systemd, service.openrc} if service else set()
        for step in change.undo:
            if not ops.is_allowed(step.command):
                raise ValueError(f"manifest step is not an allowed operation: {step.command}")
            if step.command.split()[0] not in ops.UNDO_PROGRAMS:
                raise ValueError(f"manifest step is not an undo operation: {step.command}")
            if step.command.startswith("chmod ") and not step.command.endswith(
                f" -- {change.target}"
            ):
                raise ValueError(f"manifest step changes another file: {step.command}")
            if ops.BACKUP_ROOT in step.command and run.backup_dir + "/" not in step.command:
                raise ValueError(f"manifest step uses another run's backup: {step.command}")
            if step.command.startswith("mount ") and not (
                change.fix_type == "mount_options" and step.command.endswith(f" {change.target}")
            ):
                raise ValueError(f"manifest step remounts another path: {step.command}")
            unit = ops.service_unit(step.command)
            if unit is not None and unit not in units:
                raise ValueError(f"manifest step changes another service: {step.command}")


async def undo_run(run: ApplyRun, ctx: FixContext) -> ApplyRun:
    """Undo the applied changes of an earlier run, newest first.

    Undoing an SSH change is itself guarded: the current configuration is kept as the
    watchdog's restore copy, and a new connection must succeed afterwards.
    """
    check_undo_steps(run)
    for change in reversed(run.applied):
        if change.affects_ssh:
            outcome = await _undo_guarded(change, ctx)
            change.error = outcome.error
            if outcome.status == "applied":
                change.status = ChangeStatus.ROLLED_BACK
            elif outcome.status == "undo-failed":
                change.status = ChangeStatus.UNDO_FAILED
            # Otherwise the undo did not stick and the change is still live: it stays
            # APPLIED, with the reason, so it can be undone again.
            continue
        error = await run_all(ctx.executor, change.undo)
        change.status = ChangeStatus.UNDO_FAILED if error else ChangeStatus.ROLLED_BACK
        change.error = error
    return run


async def _undo_guarded(change: AppliedChange, ctx: FixContext) -> GuardedOutcome:
    undo = change.undo
    if len(undo) != 3 or not change.backups or not undo[1].command.startswith("mv "):
        return GuardedOutcome("failed", "unexpected undo steps for an SSH change")
    backup = change.backups[0]
    staging = backup.path + ops.STAGING_SUFFIX
    current_copy = f"{ctx.backup_dir}/{backup_name(change.index, 'undo-' + backup.path)}"
    try:
        expected = await ctx.read_file(backup.server_copy)
        if expected is None:
            return GuardedOutcome("failed", f"the server backup is gone: {backup.server_copy}")
        guard = build_guard(
            ctx,
            watchdog=watchdog_names(ctx.run_id, ctx.backup_dir, change.index, undo=True),
            staging=staging,
            target=backup.path,
            restore_copy=current_copy,
            activate=undo[1:],
            reload=undo[2],
            expected=expected,
        )
        keep_current = Step(command=ops.operation("cp", "-a", "--", backup.path, current_copy))
    except (FixError, LockoutError, ValueError) as exc:
        return GuardedOutcome("failed", str(exc))
    prepare = [keep_current.model_copy(update={"mutates": False}), undo[0]]
    # Undoing the undo means putting back what is live now.
    redo = [
        Step(command=ops.operation("cp", "-a", "--", current_copy, staging)),
        Step(command=ops.operation("mv", "-f", "--", staging, backup.path)),
        undo[2],
    ]
    return await run_guarded(ctx, prepare, guard, redo)
