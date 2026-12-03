from egida.core.models import PrivilegeMode
from egida.execution.base import ExecutionResult, Executor
from egida.privileges.manager import AuthorizationStatus, PrivilegeManager


class RemoteExecutor(Executor):
    remote = True

    def __init__(self) -> None:
        self.commands: list[str] = []

    async def run(
        self, command: str, *, timeout: float = 10.0, stdin: str | None = None
    ) -> ExecutionResult:
        self.commands.append(command)
        return ExecutionResult(
            command=command, return_code=1, stderr="sudo: 1 incorrect password attempt"
        )


async def test_remote_sudo_checks_run_on_the_target_executor() -> None:
    executor = RemoteExecutor()
    manager = PrivilegeManager(PrivilegeMode.SUDO_ON_DEMAND, executor)
    assert await manager.sudo_available() is False
    assert executor.commands == ["sudo -n -v"]


async def test_remote_password_is_validated_on_the_target() -> None:
    executor = RemoteExecutor()
    manager = PrivilegeManager(
        PrivilegeMode.SUDO_ON_DEMAND, executor, password_reader=lambda _prompt: "wrong"
    )
    assert await manager.authorize(prompt=True) == AuthorizationStatus.DENIED
    assert manager.detail == "sudo rejected the password"
    assert "sudo -S -p '' -v" in executor.commands
    assert all("wrong" not in command for command in executor.commands)
