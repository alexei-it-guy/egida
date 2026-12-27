"""Run trusted commands through doas (OpenDoas), only where it needs no password.

OpenDoas reads a password from the terminal and never from stdin, and EGIDA does not open
terminals on the audited host, so a password never goes to doas: a host whose doas.conf
asks for one is reported as unavailable, with the rule to add. Measured with OpenDoas
6.8.2 (Alpine 3.25): ``doas -n`` refuses with "Authentication required" when the rule
needs a password and "Operation not permitted" when no rule allows the command; the
command's exit status and stdin pass through; the environment is reset to a safe PATH.
"""

import re

from egida.execution.base import ExecutionResult, Executor, run_with

NONINTERACTIVE_PREFIX = "doas -n -- "

_REFUSAL = re.compile(
    r"^doas: (Authentication required|Authorization required|Operation not permitted|"
    r"Authentication failed|not permitted)",
    re.IGNORECASE | re.MULTILINE,
)
_PASSWORD_REQUIRED = re.compile(r"^doas: (Authentication|Authorization) required", re.MULTILINE)
_NOT_FOUND = re.compile(r"^doas: .*: command not found", re.IGNORECASE | re.MULTILINE)

#: What to add to doas.conf so EGIDA can elevate without a terminal.
NOPASS_HINT = "add 'permit nopass {user} as root' to /etc/doas.conf (or /etc/doas.d/)"


def is_refusal(stderr: str) -> bool:
    return bool(_REFUSAL.search(stderr))


def password_required(stderr: str) -> bool:
    return bool(_PASSWORD_REQUIRED.search(stderr))


def classify(result: ExecutionResult) -> ExecutionResult:
    """Mark doas's own failures so they are never mistaken for the audited command's output."""
    if result.return_code in {0, None}:
        return result
    if is_refusal(result.stderr):
        return result.model_copy(update={"privilege_denied": True})
    if _NOT_FOUND.search(result.stderr):
        return result.model_copy(update={"command_missing": True})
    return result


class DoasExecutor(Executor):
    """Prefix commands with ``doas -n``; no password is ever sent."""

    def __init__(self, inner: Executor) -> None:
        self.inner = inner
        self.host_key_fingerprint = inner.host_key_fingerprint
        self.remote = inner.remote

    async def run(
        self, command: str, *, timeout: float = 10.0, stdin: str | None = None
    ) -> ExecutionResult:
        return classify(await run_with(self.inner, NONINTERACTIVE_PREFIX + command, timeout, stdin))

    async def close(self) -> None:
        await self.inner.close()
