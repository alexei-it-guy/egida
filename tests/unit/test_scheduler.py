from egida.core.models import AuditRule, PrivilegeLevel, PrivilegeMode, ResultStatus
from egida.core.scheduler import AuditScheduler
from egida.execution.base import ExecutionResult, Executor
from egida.privileges.manager import AuthorizationStatus, PrivilegeManager


class SchedulerExecutor(Executor):
    def __init__(self) -> None:
        self.commands: list[str] = []

    def run(self, command: str, *, timeout: float = 10.0) -> ExecutionResult:
        self.commands.append(command)
        return ExecutionResult(command=command, stdout="2", return_code=0)


def _rule(rule_id: str, privilege: PrivilegeLevel) -> AuditRule:
    return AuditRule(id=rule_id, title=rule_id, category="kernel", severity="low",
                     check_type="command_output", parameters={"command_key": "aslr"},
                     expected_values=["2"], remediation_recommendation="review",
                     required_privilege=privilege)


def test_scheduler_runs_unprivileged_and_defers_sudo() -> None:
    manager = PrivilegeManager()
    result = AuditScheduler().run([_rule("user.check", PrivilegeLevel.USER),
                                   _rule("sudo.check", PrivilegeLevel.SUDO)],
                                  SchedulerExecutor(), manager)
    assert [item.rule_id for item in result.results] == ["user.check", "sudo.check"]
    assert result.results[0].status == ResultStatus.PASS
    assert result.results[1].status == ResultStatus.NOT_CHECKED
    assert result.pending_rule_ids == ["sudo.check"]


def test_root_does_not_run_privileged_rules_without_explicit_authorization() -> None:
    executor = SchedulerExecutor()
    manager = PrivilegeManager(PrivilegeMode.SUDO_ON_DEMAND, target_uid=0)
    result = AuditScheduler().run(
        [_rule("user.check", PrivilegeLevel.USER), _rule("root.check", PrivilegeLevel.ROOT)],
        executor, manager,
    )

    assert len(executor.commands) == 1
    assert [item.status for item in result.results] == [
        ResultStatus.PASS, ResultStatus.NOT_CHECKED,
    ]
    assert result.pending_rule_ids == ["root.check"]
    assert result.authorization_status == AuthorizationStatus.NOT_REQUESTED


def test_root_authorization_runs_privileged_rules_after_user_rules() -> None:
    events: list[str] = []

    class OrderedExecutor(SchedulerExecutor):
        def run(self, command: str, *, timeout: float = 10.0) -> ExecutionResult:
            events.append("run")
            return super().run(command, timeout=timeout)

    class OrderedRootManager(PrivilegeManager):
        def authorize(self, *, prompt: bool = False) -> AuthorizationStatus:
            events.append("authorize")
            return super().authorize(prompt=prompt)

    executor = OrderedExecutor()
    manager = OrderedRootManager(PrivilegeMode.SUDO_ON_DEMAND, target_uid=0)
    result = AuditScheduler().run(
        [_rule("user.check", PrivilegeLevel.USER), _rule("root.check", PrivilegeLevel.ROOT)],
        executor, manager, authorize=True,
    )

    assert events == ["run", "authorize", "run"]
    assert result.authorization_status == AuthorizationStatus.AUTHORIZED
    assert [item.status for item in result.results] == [ResultStatus.PASS, ResultStatus.PASS]


def test_scheduler_can_authorize_noninteractive_sudo(monkeypatch) -> None:
    manager = PrivilegeManager(PrivilegeMode.SUDO_ON_DEMAND)
    monkeypatch.setattr(manager, "sudo_available", lambda: True)
    result = AuditScheduler().run([_rule("sudo.check", PrivilegeLevel.SUDO)],
                                  SchedulerExecutor(), manager, authorize=True)
    assert result.authorization_status == AuthorizationStatus.AUTHORIZED
    assert result.results[0].status == ResultStatus.PASS
