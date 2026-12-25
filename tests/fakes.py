"""Test doubles that emulate a remote Linux host behind the Executor interface."""

from collections.abc import Awaitable, Callable
from typing import Any

from egida.core.models import AuditRule, PrivilegeLevel
from egida.execution.base import ENVIRONMENT_PREFIX, ExecutionResult, Executor
from egida.privileges.sudo import NONINTERACTIVE_PREFIX, PASSWORD_PREFIX

DEBIAN_OS_RELEASE = (
    'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n'
    'NAME="Debian GNU/Linux"\n'
    'VERSION_ID="12"\n'
    "ID=debian\n"
)

DEFAULT_TOOLS = (
    "/usr/bin:\ncat\ngetent\nid\nss\nstat\nsudo\nsystemctl\ntest\nuname\n\n/usr/sbin:\nsysctl\n"
)

PASSWORD_VALIDATE = "sudo -S -p '' -v"


class FakeHost(Executor):
    """Answer commands by exact match after removing the fixed environment prefix.

    When ``sudo_password`` is set, ``sudo -S`` commands succeed only if that password
    arrives on stdin, and then answer like the matching ``sudo -n --`` command; ``sudo -n``
    itself is refused (a password is required) unless ``sudo_ticket`` and a password was
    validated, like a real sudo that reuses its ticket.
    """

    remote = True
    host_key_fingerprint = "ssh-ed25519 SHA256:fake"

    def __init__(
        self,
        responses: dict[str, ExecutionResult] | None = None,
        *,
        uid: int = 1000,
        os_release: str = DEBIAN_OS_RELEASE,
        tools: str = DEFAULT_TOOLS,
        sudo_password: str | None = None,
        sudo_ticket: bool = False,
    ) -> None:
        self.commands: list[str] = []
        self.sudo_ticket = sudo_ticket
        self.ticket = False
        #: Timeout each command was given, by command.
        self.timeouts: dict[str, float] = {}
        self.stdins: list[str | None] = []
        self.sudo_password = sudo_password
        self.responses = {
            "id -u": ok(f"{uid}\n"),
            "id -un": ok("auditor\n" if uid else "root\n"),
            "cat -- /etc/os-release": ok(os_release),
            "uname -r": ok("6.1.0-18-amd64\n"),
            "uname -m": ok("x86_64\n"),
            "uname -n": ok("web01\n"),
            "test -d /run/systemd/system": ok(""),
            "systemd-detect-virt": ExecutionResult(command="", stdout="kvm\n", return_code=0),
            "sudo -n -v": refused("sudo: a password is required"),
            "sudo -n -l": refused("sudo: a password is required"),
        }
        self.responses[_inventory_command()] = ExecutionResult(
            command="", stdout=tools, return_code=2
        )
        self.responses.update(responses or {})

    async def run(
        self, command: str, *, timeout: float = 10.0, stdin: str | None = None
    ) -> ExecutionResult:
        self.commands.append(command)
        self.timeouts[command] = timeout
        self.stdins.append(stdin)
        bare = command.removeprefix(ENVIRONMENT_PREFIX + " ")
        if (
            self.sudo_password is not None
            and bare.startswith(NONINTERACTIVE_PREFIX)
            and not self.ticket
        ):
            return refused("sudo: a password is required").model_copy(update={"command": command})
        if bare == PASSWORD_VALIDATE or bare.startswith(PASSWORD_PREFIX):
            secret = f"{self.sudo_password}\n"
            if self.sudo_password is None or not (stdin or "").startswith(secret):
                return refused("sudo: 1 incorrect password attempt").model_copy(
                    update={"command": command}
                )
            self.ticket = self.sudo_ticket
            if bare == PASSWORD_VALIDATE:
                return ok("").model_copy(update={"command": command})
            bare = NONINTERACTIVE_PREFIX + bare.removeprefix(PASSWORD_PREFIX)
        response = self.responses.get(bare)
        if response is None:
            if bare.startswith(NONINTERACTIVE_PREFIX):
                return refused("sudo: a password is required").model_copy(
                    update={"command": command}
                )
            return ExecutionResult(command=command, return_code=127, stderr="command not found")
        return response.model_copy(update={"command": command})


def ok(stdout: str) -> ExecutionResult:
    return ExecutionResult(command="", stdout=stdout, return_code=0)


def refused(stderr: str) -> ExecutionResult:
    return ExecutionResult(command="", stderr=stderr, return_code=1)


def _inventory_command() -> str:
    from egida.execution.command import DISCOVERY_COMMANDS

    return DISCOVERY_COMMANDS["tool_inventory"]


def returns[T](value: Callable[[], T]) -> Callable[[], Awaitable[T]]:
    """Wrap a plain callable as a coroutine function, for monkeypatching async methods."""

    async def wrapper() -> T:
        return value()

    return wrapper


ASLR_COMMAND = "cat -- /proc/sys/kernel/randomize_va_space"


def make_rule(
    rule_id: str = "test.rule",
    *,
    command: str = ASLR_COMMAND,
    expect: dict[str, Any] | None = None,
    privilege: PrivilegeLevel = PrivilegeLevel.NONE,
    check: dict[str, Any] | list[dict[str, Any]] | None = None,
    **fields: Any,
) -> AuditRule:
    """A catalogue rule built in code; defaults to the ASLR check."""
    values: dict[str, Any] = {
        "id": rule_id,
        "title": rule_id,
        "category": rule_id.split(".")[0],
        "severity": "high",
        "privilege": privilege,
        "check": check
        or {
            "command": command,
            "parse": "raw",
            "expect": expect or {"operator": "equals", "value": "2"},
        },
    }
    values.update(fields)
    return AuditRule.model_validate(values)
