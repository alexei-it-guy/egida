import shlex
import subprocess

from egida.execution.base import ExecutionResult, Executor


class LocalExecutor(Executor):
    def run(
        self, command: str, *, timeout: float = 10.0, stdin: str | None = None
    ) -> ExecutionResult:
        try:
            completed = subprocess.run(
                shlex.split(command),
                capture_output=True,
                text=True,
                input=stdin,
                stdin=None if stdin is not None else subprocess.DEVNULL,
                timeout=timeout,
                check=False,
            )
            return ExecutionResult(
                command=command,
                stdout=completed.stdout,
                stderr=completed.stderr,
                return_code=completed.returncode,
            )
        except subprocess.TimeoutExpired as exc:
            return ExecutionResult(
                command=command,
                stdout=str(exc.stdout or ""),
                stderr="command timed out",
                timed_out=True,
            )
        except FileNotFoundError as exc:
            return ExecutionResult(command=command, stderr=str(exc), command_missing=True)
        except OSError as exc:
            return ExecutionResult(
                command=command, stderr=str(exc), transport_error=f"local execution failed: {exc}"
            )
