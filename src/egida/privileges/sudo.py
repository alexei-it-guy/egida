"""Run trusted commands through sudo without ever placing a secret on the command line."""

import re
from collections.abc import Callable

from egida.execution.base import ExecutionResult, Executor, run_with

NONINTERACTIVE_PREFIX = "sudo -n -- "
PASSWORD_PREFIX = "sudo -S -p '' -- "

_REFUSAL = re.compile(
    r"^sudo: .*(password is required|incorrect password|is not allowed to execute|"
    r"not in the sudoers file|may not run sudo|terminal is required|must have a tty|"
    r"no tty present)",
    re.IGNORECASE | re.MULTILINE,
)
_TTY_REQUIRED = re.compile(r"terminal is required|must have a tty|no tty present", re.IGNORECASE)
_NOT_FOUND = re.compile(r"^sudo: .*command not found", re.IGNORECASE | re.MULTILINE)


def is_refusal(stderr: str) -> bool:
    return bool(_REFUSAL.search(stderr))


def requires_tty(stderr: str) -> bool:
    return bool(_TTY_REQUIRED.search(stderr))


def classify(result: ExecutionResult) -> ExecutionResult:
    """Mark sudo's own failures so they are never mistaken for the audited command's output."""
    if result.return_code in {0, None}:
        return result
    if is_refusal(result.stderr):
        return result.model_copy(update={"privilege_denied": True})
    if _NOT_FOUND.search(result.stderr):
        return result.model_copy(update={"command_missing": True})
    return result


class SudoExecutor(Executor):
    """Prefix commands with sudo; the password, if any, is only ever sent on stdin.

    ``credential`` is read at call time so the manager can drop it at any moment.
    """

    def __init__(self, inner: Executor, credential: Callable[[], str | None]) -> None:
        self.inner = inner
        self.credential = credential
        self.host_key_fingerprint = inner.host_key_fingerprint
        self.remote = inner.remote

    async def run(
        self, command: str, *, timeout: float = 10.0, stdin: str | None = None
    ) -> ExecutionResult:
        secret = self.credential()
        if secret is None:
            return classify(
                await run_with(self.inner, NONINTERACTIVE_PREFIX + command, timeout, stdin)
            )
        # sudo reads the password line itself; the rest of stdin reaches the command.
        data = f"{secret}\n" + (stdin or "")
        return classify(await run_with(self.inner, PASSWORD_PREFIX + command, timeout, data))

    async def close(self) -> None:
        await self.inner.close()
