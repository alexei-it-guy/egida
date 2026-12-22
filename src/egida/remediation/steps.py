"""Run apply-mode write steps, refusing anything outside the operations list."""

from egida.execution.base import Executor
from egida.remediation import operations as ops
from egida.remediation.models import Step

STEP_TIMEOUT = 30.0


async def run_step(executor: Executor, step: Step) -> str | None:
    """Run one write step; returns an error message, or None on success."""
    if not ops.is_allowed(step.command):
        return f"not an allowed apply operation: {step.command}"
    result = await executor.run(step.command, timeout=STEP_TIMEOUT, stdin=step.stdin)
    if result.timed_out:
        return f"timed out: {step.command}"
    if result.transport_error:
        return result.transport_error
    if result.privilege_denied or result.return_code != 0:
        detail = result.stderr.strip().splitlines()
        return f"{step.command}: {detail[0] if detail else f'exit {result.return_code}'}"
    return None


async def run_until_failure(executor: Executor, steps: list[Step]) -> str | None:
    for step in steps:
        if error := await run_step(executor, step):
            return error
    return None


async def run_all(executor: Executor, steps: list[Step]) -> str | None:
    """Run every step even after a failure, so undo restores as much as it can."""
    errors = [error for step in steps if (error := await run_step(executor, step))]
    return "; ".join(errors) or None
