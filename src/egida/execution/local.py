import asyncio
import contextlib
import shlex
import subprocess

from egida.execution.base import ExecutionResult, Executor


class LocalExecutor(Executor):
    """Run trusted commands on the workstation itself, without a shell."""

    async def run(
        self, command: str, *, timeout: float = 10.0, stdin: str | None = None
    ) -> ExecutionResult:
        try:
            process = await asyncio.create_subprocess_exec(
                *shlex.split(command),
                stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            return ExecutionResult(command=command, stderr=str(exc), command_missing=True)
        except OSError as exc:
            return ExecutionResult(
                command=command, stderr=str(exc), transport_error=f"local execution failed: {exc}"
            )
        data = stdin.encode() if stdin is not None else None
        try:
            out, err = await asyncio.wait_for(process.communicate(data), timeout)
        except TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                process.kill()
            await process.wait()
            return ExecutionResult(command=command, stderr="command timed out", timed_out=True)
        return ExecutionResult(
            command=command,
            stdout=out.decode(errors="replace"),
            stderr=err.decode(errors="replace"),
            return_code=process.returncode,
        )
