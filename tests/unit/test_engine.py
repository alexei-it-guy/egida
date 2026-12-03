from egida.core.engine import evaluate
from egida.core.models import AuditRule, ResultStatus
from egida.execution.base import ExecutionResult, Executor


class FakeExecutor(Executor):
    def __init__(self, result: ExecutionResult) -> None:
        self.result = result

    async def run(self, command: str, *, timeout: float = 10.0) -> ExecutionResult:
        return self.result.model_copy(update={"command": command})


async def test_aslr_rule_passes_from_trusted_command() -> None:
    rule = AuditRule(
        id="kernel.aslr",
        title="ASLR",
        description="x",
        category="kernel",
        severity="high",
        check_type="command_output",
        parameters={"command_key": "aslr"},
        expected_values=["2"],
        remediation_recommendation="review",
    )
    result = await evaluate(
        rule, FakeExecutor(ExecutionResult(command="", stdout="2\n", return_code=0))
    )
    assert result.status == ResultStatus.PASS


async def test_unknown_command_key_is_error() -> None:
    rule = AuditRule(
        id="kernel.unknown",
        title="x",
        description="x",
        category="kernel",
        severity="high",
        check_type="command_output",
        parameters={"command_key": "not-registered"},
        remediation_recommendation="review",
    )
    result = await evaluate(rule, FakeExecutor(ExecutionResult(command="")))
    assert result.status == ResultStatus.ERROR


async def test_optional_missing_capability_is_not_applicable() -> None:
    rule = AuditRule(
        id="ssh.optional",
        title="x",
        description="x",
        category="ssh",
        severity="medium",
        check_type="ssh_config",
        parameters={"key": "PermitRootLogin", "optional": True},
        remediation_recommendation="review",
    )
    result = await evaluate(
        rule, FakeExecutor(ExecutionResult(command="", return_code=1, stderr="missing"))
    )
    assert result.status == ResultStatus.NOT_APPLICABLE


async def test_typed_numeric_operator_passes() -> None:
    rule = AuditRule(
        id="kernel.swappiness",
        title="Swappiness",
        description="x",
        category="kernel",
        severity="medium",
        check_type="sysctl_value",
        parameters={"key": "vm.swappiness"},
        expected_values=["10"],
        operator="numeric_gte",
        remediation_recommendation="review",
    )
    result = await evaluate(
        rule,
        FakeExecutor(ExecutionResult(command="", stdout="10\n", return_code=0)),
    )
    assert result.status == ResultStatus.PASS


async def test_typed_equals_does_not_accept_substring() -> None:
    rule = AuditRule(
        id="ssh.password-auth",
        title="Password auth",
        description="x",
        category="ssh",
        severity="high",
        check_type="command_output",
        parameters={"command_key": "ssh_config_file"},
        expected_values=["no"],
        operator="equals",
        remediation_recommendation="review",
    )
    result = await evaluate(
        rule,
        FakeExecutor(
            ExecutionResult(command="", stdout="PasswordAuthentication=yes\n", return_code=0)
        ),
    )
    assert result.status == ResultStatus.FAIL


async def test_collection_rule_records_evidence_without_assertion() -> None:
    rule = AuditRule(
        id="system.inventory",
        title="Inventory",
        description="x",
        category="system",
        severity="low",
        check_type="collection",
        parameters={"command_key": "passwd_database"},
        remediation_recommendation="review",
    )
    result = await evaluate(
        rule,
        FakeExecutor(
            ExecutionResult(command="", stdout="root:x:0:0:root:/root:/bin/bash\n", return_code=0)
        ),
    )
    assert result.status == ResultStatus.PASS
    assert result.limitation == "collection-only; no compliance assertion"
