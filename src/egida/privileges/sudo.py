"""Run trusted commands through sudo without ever placing a secret on the command line."""

import re
from collections.abc import Callable

from egida.execution.base import ExecutionResult, Executor, run_with

NONINTERACTIVE_PREFIX = "sudo -n -- "
#: ``-k`` ignores a cached ticket, so sudo always reads the password line itself.
PASSWORD_PREFIX = "sudo -S -k -p '' -- "

_REFUSAL = re.compile(
    r"^sudo: .*(password is required|incorrect password|is not allowed to execute|"
    r"not in the sudoers file|may not run sudo|terminal is required|must have a tty|"
    r"no tty present)",
    re.IGNORECASE | re.MULTILINE,
)
_TTY_REQUIRED = re.compile(r"terminal is required|must have a tty|no tty present", re.IGNORECASE)
#: sudo -n refusing before it runs anything, because this command needs a password.
_PASSWORD_REQUIRED = re.compile(r"^sudo: (a )?password is required", re.MULTILINE)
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


def _password_required(result: ExecutionResult) -> bool:
    return result.return_code == 1 and bool(_PASSWORD_REQUIRED.search(result.stderr))


class SudoExecutor(Executor):
    """Prefix commands with sudo; the password, if any, is only ever sent on stdin.

    Each command is tried with ``sudo -n`` first; the password is sent only when sudo
    refuses it for lack of one, and then with ``-k`` so sudo is sure to consume it.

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
        first = await run_with(self.inner, NONINTERACTIVE_PREFIX + command, timeout, stdin)
        if secret is None or not _password_required(first):
            # Ran (a ticket or NOPASSWD) or failed for another reason: no password sent.
            return classify(first)
        # sudo -n proved this command needs a password and ran nothing. With -k sudo
        # ignores any ticket and reads the password line itself, so it never reaches the
        # command: only the rest of stdin does. Without that, a host whose sudo reuses its
        # ticket would hand the password to the command (``tee`` would write it to a file).
        data = f"{secret}\n" + (stdin or "")
        return classify(await run_with(self.inner, PASSWORD_PREFIX + command, timeout, data))

    async def close(self) -> None:
        await self.inner.close()
