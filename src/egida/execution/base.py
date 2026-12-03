import asyncio
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable, Iterable

from pydantic import BaseModel

# Exit codes used by ``env`` (and POSIX shells) when a program cannot be found or executed.
EXIT_COMMAND_NOT_FOUND = 127
EXIT_COMMAND_NOT_EXECUTABLE = 126

SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
ENVIRONMENT_PREFIX = f"env LC_ALL=C LANG=C PATH={SAFE_PATH}"


class ExecutionResult(BaseModel):
    """Outcome of one command.

    ``command_missing`` means the program does not exist on the target, ``transport_error``
    means the executor itself failed (connection, channel), ``timed_out`` means the command
    did not finish in time, and ``privilege_denied`` means sudo refused to run it. None of
    these may ever be interpreted as a FAIL. Data sent on stdin is never stored here.
    """

    command: str
    stdout: str = ""
    stderr: str = ""
    return_code: int | None = None
    timed_out: bool = False
    command_missing: bool = False
    transport_error: str | None = None
    privilege_denied: bool = False

    @property
    def unavailable(self) -> bool:
        return self.command_missing or self.return_code == EXIT_COMMAND_NOT_FOUND


class Executor(ABC):
    #: SHA256 fingerprint of the verified host key, when the executor is remote.
    host_key_fingerprint: str | None = None
    remote: bool = False

    @abstractmethod
    async def run(
        self, command: str, *, timeout: float = 10.0, stdin: str | None = None
    ) -> ExecutionResult:
        """Run one trusted command; ``stdin`` is sent once and never logged.

        Executors are asynchronous so one SSH connection can carry several channels at
        once and so the TUI event loop is never blocked.
        """

    async def close(self) -> None:
        """Release the connection, if any. Safe to call more than once."""
        return None


async def run_with(
    executor: Executor, command: str, timeout: float, stdin: str | None
) -> ExecutionResult:
    """Call ``executor.run`` passing ``stdin`` only when there is data to send."""
    if stdin is None:
        return await executor.run(command, timeout=timeout)
    return await executor.run(command, timeout=timeout, stdin=stdin)


class WrappedExecutor(Executor):
    def __init__(self, inner: Executor, command_wrapper: Callable[[str], str]) -> None:
        self.inner = inner
        self.command_wrapper = command_wrapper
        self.host_key_fingerprint = inner.host_key_fingerprint
        self.remote = inner.remote

    async def run(
        self, command: str, *, timeout: float = 10.0, stdin: str | None = None
    ) -> ExecutionResult:
        return await run_with(self.inner, self.command_wrapper(command), timeout, stdin)

    async def close(self) -> None:
        await self.inner.close()


#: OpenSSH allows 10 sessions per connection by default (MaxSessions); stay well below it.
MAX_PARALLEL_COMMANDS = 4


async def gather_limited[T](
    coroutines: Iterable[Awaitable[T]], limit: int = MAX_PARALLEL_COMMANDS
) -> list[T]:
    """Await coroutines concurrently, at most ``limit`` at a time, keeping their order."""
    semaphore = asyncio.Semaphore(max(1, limit))

    async def bounded(item: Awaitable[T]) -> T:
        async with semaphore:
            return await item

    return list(await asyncio.gather(*(bounded(item) for item in coroutines)))


def with_environment(command: str) -> str:
    """Force a predictable locale and PATH so output parsing does not depend on the target."""
    return f"{ENVIRONMENT_PREFIX} {command}"


class EnvironmentExecutor(WrappedExecutor):
    """Prefix every command with a fixed locale and PATH.

    It must be the innermost wrapper so privileged commands become
    ``env ... sudo -n -- <command>`` and sudoers rules can match the real command.
    """

    def __init__(self, inner: Executor) -> None:
        super().__init__(inner, with_environment)
