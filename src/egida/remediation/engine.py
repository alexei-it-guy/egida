"""Plan, apply, verify and undo fixes on one connected host.

Every change runs as: back up, apply, verify by re-running the rule's own audit check,
and undo automatically unless the rule now passes. Changes flagged ``affects_ssh`` are
blocked until the anti-lockout flow exists; nothing here can skip that check.
"""

from collections.abc import Callable
from datetime import UTC, datetime

from egida.core.engine import evaluate
from egida.core.models import AuditResult, AuditRule, PrivilegeLevel, ResultStatus
from egida.remediation import operations as ops
from egida.remediation.handlers import HANDLERS, FixContext, FixError, Prepared
from egida.remediation.models import (
    AppliedChange,
    ApplyRun,
    ChangeStatus,
    PlannedChange,
    Step,
)

STEP_TIMEOUT = 30.0
ANTI_LOCKOUT_REASON = (
    "changes that affect SSH need the anti-lockout flow (rollback timer and new-connection "
    "test), which is not available yet"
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
    # Checked before any handler runs, so no fix type can bypass it.
    if change.affects_ssh:
        return _with(change, ChangeStatus.BLOCKED, ANTI_LOCKOUT_REASON)
    handler = HANDLERS.get(change.fix_type)
    if handler is None:
        return _with(
            change, ChangeStatus.UNSUPPORTED, f"no handler for {change.fix_type} fixes yet"
        )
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
    mutated = False
    error: str | None = None
    for step in prepared.steps:
        mutated = mutated or step.mutates
        error = await run_step(ctx, step)
        if error:
            break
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
    undo_error = await run_steps(ctx, prepared.undo)
    if undo_error:
        change.status = ChangeStatus.UNDO_FAILED
        change.error = f"{error}; undo failed: {undo_error}"
    else:
        change.status = outcome
    return prepared.local_files


async def run_step(ctx: FixContext, step: Step) -> str | None:
    """Run one write step; returns an error message, or None on success."""
    if not ops.is_allowed(step.command):
        return f"not an allowed apply operation: {step.command}"
    result = await ctx.executor.run(step.command, timeout=STEP_TIMEOUT, stdin=step.stdin)
    if result.timed_out:
        return f"timed out: {step.command}"
    if result.transport_error:
        return result.transport_error
    if result.privilege_denied or result.return_code != 0:
        detail = result.stderr.strip().splitlines()
        return f"{step.command}: {detail[0] if detail else f'exit {result.return_code}'}"
    return None


async def run_steps(ctx: FixContext, steps: list[Step]) -> str | None:
    """Run every step even after a failure, so undo restores as much as it can."""
    errors = [error for step in steps if (error := await run_step(ctx, step))]
    return "; ".join(errors) or None


def check_undo_steps(run: ApplyRun) -> None:
    """Refuse a manifest whose undo steps are not allowed or point at another run."""
    for change in run.applied:
        for step in change.undo:
            if not ops.is_allowed(step.command):
                raise ValueError(f"manifest step is not an allowed operation: {step.command}")
            if step.command.startswith(("tee ", "mkdir ")):
                raise ValueError(f"manifest step is not an undo operation: {step.command}")
            if step.command.startswith("chmod ") and not step.command.endswith(
                f" -- {change.target}"
            ):
                raise ValueError(f"manifest step changes another file: {step.command}")
            if ops.BACKUP_ROOT in step.command and run.backup_dir + "/" not in step.command:
                raise ValueError(f"manifest step uses another run's backup: {step.command}")


async def undo_run(run: ApplyRun, ctx: FixContext) -> ApplyRun:
    """Undo the applied changes of an earlier run, newest first."""
    check_undo_steps(run)
    for change in reversed(run.applied):
        error = await run_steps(ctx, change.undo)
        change.status = ChangeStatus.UNDO_FAILED if error else ChangeStatus.ROLLED_BACK
        change.error = error
    return run
