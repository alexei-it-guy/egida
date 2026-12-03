from typing import Any

from egida.core.engine import evaluate
from egida.core.models import AuditRule, ResultStatus, TargetFacts
from egida.execution.base import ExecutionResult, Executor


class OneShot(Executor):
    def __init__(self, result: ExecutionResult) -> None:
        self.result = result
        self.commands: list[str] = []

    def run(self, command: str, *, timeout: float = 10.0) -> ExecutionResult:
        self.commands.append(command)
        return self.result.model_copy(update={"command": command})


def _rule(check_type: str = "command_output", **overrides: Any) -> AuditRule:
    values: dict[str, Any] = {
        "id": "test.rule", "title": "t", "category": "kernel", "severity": "high",
        "check_type": check_type, "parameters": {"command_key": "aslr"},
        "expected_values": ["2"],
    }
    values.update(overrides)
    return AuditRule(**values)


def _facts(**overrides: Any) -> TargetFacts:
    values: dict[str, Any] = {
        "distribution_id": "debian", "distribution_version": "12", "tools_probed": True,
        "available_tools": ["cat", "getent", "rpm", "ss", "stat", "systemctl", "test", "uname"],
    }
    values.update(overrides)
    return TargetFacts(**values)


def test_remote_command_not_found_is_error_not_fail() -> None:
    result = evaluate(_rule(), OneShot(ExecutionResult(command="", return_code=127)))
    assert result.status == ResultStatus.ERROR


def test_optional_remote_command_not_found_is_not_applicable() -> None:
    rule = _rule(parameters={"command_key": "aslr", "optional": True})
    result = evaluate(rule, OneShot(ExecutionResult(command="", return_code=127)))
    assert result.status == ResultStatus.NOT_APPLICABLE


def test_transport_error_is_error_even_for_optional_rules() -> None:
    rule = _rule(parameters={"command_key": "aslr", "optional": True})
    result = evaluate(rule, OneShot(ExecutionResult(command="", transport_error="channel lost")))
    assert result.status == ResultStatus.ERROR
    assert result.error == "channel lost"


def test_timeout_is_error() -> None:
    result = evaluate(_rule(), OneShot(ExecutionResult(command="", timed_out=True)))
    assert result.status == ResultStatus.ERROR


def test_not_executable_is_error() -> None:
    result = evaluate(_rule(), OneShot(ExecutionResult(command="", return_code=126)))
    assert result.status == ResultStatus.ERROR


def test_missing_tool_from_facts_skips_execution() -> None:
    executor = OneShot(ExecutionResult(command="", return_code=0))
    rule = _rule(check_type="sysctl_value", parameters={"key": "kernel.randomize_va_space"})
    result = evaluate(rule, executor, facts=_facts())
    assert result.status == ResultStatus.ERROR
    assert "sysctl" in (result.error or "")
    assert executor.commands == []


def test_firewall_uses_only_installed_backends() -> None:
    executor = OneShot(ExecutionResult(command="", stdout="-P INPUT DROP", return_code=0))
    rule = _rule(parameters={"command_key": "firewall", "optional": True},
                 expected_values=["DROP"])
    result = evaluate(rule, executor, facts=_facts(available_tools=["iptables"]))
    assert result.status == ResultStatus.PASS
    assert executor.commands == ["iptables -S"]


def test_listening_ports_uses_netstat_when_ss_is_missing() -> None:
    executor = OneShot(ExecutionResult(command="", stdout="tcp 0 0 0.0.0.0:22 LISTEN\n",
                                       return_code=0))
    rule = _rule(parameters={"command_key": "listening_ports"}, expected_values=["LISTEN"])
    facts = _facts(distribution_id="alpine", available_tools=["netstat"])

    result = evaluate(rule, executor, facts=facts)

    assert result.status == ResultStatus.PASS
    assert executor.commands == ["netstat -lntu"]


def test_unsupported_distribution_is_not_applicable() -> None:
    executor = OneShot(ExecutionResult(command="", stdout="2", return_code=0))
    rule = _rule(supported_distributions=["debian", "ubuntu"])
    facts = _facts(distribution_id="rocky", distribution_like=["rhel", "fedora"])
    result = evaluate(rule, executor, facts=facts)
    assert result.status == ResultStatus.NOT_APPLICABLE
    assert executor.commands == []


def test_unknown_distribution_still_evaluates_with_limitation() -> None:
    executor = OneShot(ExecutionResult(command="", stdout="2", return_code=0))
    rule = _rule(supported_distributions=["debian"])
    result = evaluate(rule, executor, facts=_facts(distribution_id=None))
    assert result.status == ResultStatus.PASS
    assert result.limitation == "target distribution could not be identified"


def test_evidence_and_errors_are_sanitized() -> None:
    hashed = "root:$6$salt$abcdefghijkl:19000:0:99999:7:::\npassword=hunter2\n2"
    result = evaluate(_rule(), OneShot(ExecutionResult(command="", stdout=hashed, return_code=0)))
    assert "$6$" not in result.evidence
    assert "hunter2" not in result.evidence
    failed = evaluate(_rule(), OneShot(ExecutionResult(command="",
                                                       transport_error="token=abc123")))
    assert "abc123" not in (failed.error or "")


def test_file_content_keeps_only_matching_lines() -> None:
    content = "line one\nPermitRootLogin no\nsecret stuff\n"
    rule = _rule(check_type="file_content", parameters={"path": "/etc/x"},
                 expected_values=["PermitRootLogin no"])
    result = evaluate(rule, OneShot(ExecutionResult(command="", stdout=content, return_code=0)))
    assert result.status == ResultStatus.PASS
    assert result.evidence == "PermitRootLogin no"


def test_package_check_on_rpm_target_uses_rpm_query() -> None:
    executor = OneShot(ExecutionResult(command="", stdout="audit-3.1.2-1.el9.x86_64\n",
                                       return_code=0))
    rule = _rule(check_type="package_installed", parameters={"package": "auditd"})
    result = evaluate(rule, executor, facts=_facts(package_manager="rpm"))
    assert result.status == ResultStatus.PASS
    assert executor.commands == ["rpm -q -- auditd"]


def test_package_check_on_apk_target_uses_apk_query() -> None:
    executor = OneShot(ExecutionResult(command="", stdout="openssh-server\n", return_code=0))
    rule = _rule(check_type="package_installed", parameters={"package": "openssh-server"})
    facts = _facts(distribution_id="alpine", package_manager="apk", available_tools=["apk"])

    result = evaluate(rule, executor, facts=facts)

    assert result.status == ResultStatus.PASS
    assert executor.commands == ["apk info --exists -- openssh-server"]


def test_missing_optional_apk_package_is_not_applicable() -> None:
    executor = OneShot(ExecutionResult(command="", return_code=1,
                                       stderr="package is not installed"))
    rule = _rule(check_type="package_installed",
                 parameters={"package": "openssh-server", "optional": True})
    facts = _facts(distribution_id="alpine", package_manager="apk", available_tools=["apk"])

    result = evaluate(rule, executor, facts=facts)

    assert result.status == ResultStatus.NOT_APPLICABLE
    assert executor.commands == ["apk info --exists -- openssh-server"]


def test_ssh_config_evidence_keeps_only_the_directive() -> None:
    config = "# header\n#PermitRootLogin prohibit-password\nPort 22\nUsePAM yes\n"
    rule = _rule(check_type="ssh_config",
                 parameters={"key": "PermitRootLogin", "expected": "no"})
    result = evaluate(rule, OneShot(ExecutionResult(command="", stdout=config, return_code=0)))
    assert result.status == ResultStatus.FAIL
    assert result.evidence == "#PermitRootLogin prohibit-password"


def test_ssh_config_evidence_reports_missing_directive() -> None:
    rule = _rule(check_type="ssh_config",
                 parameters={"key": "PasswordAuthentication", "expected": "no"})
    result = evaluate(rule, OneShot(ExecutionResult(command="", stdout="Port 22\n",
                                                    return_code=0)))
    assert result.evidence == "PasswordAuthentication is not set"


def test_ssh_config_prefers_effective_sshd_output() -> None:
    executor = OneShot(ExecutionResult(command="", stdout="permitrootlogin no\n",
                                       return_code=0))
    rule = _rule(check_type="ssh_config",
                 parameters={"key": "PermitRootLogin", "expected": "no"})
    result = evaluate(rule, executor)
    assert result.status == ResultStatus.PASS
    assert executor.commands == ["sshd -T"]
    assert result.limitation == "evaluated against effective sshd configuration"


def test_ssh_config_falls_back_to_file_when_sshd_t_fails() -> None:
    class SSHFallback(Executor):
        def __init__(self) -> None:
            self.commands: list[str] = []

        def run(self, command: str, *, timeout: float = 10.0) -> ExecutionResult:
            self.commands.append(command)
            if command == "sshd -T":
                return ExecutionResult(command=command, return_code=1,
                                       stderr="missing privilege separation directory")
            return ExecutionResult(command=command,
                                   stdout="PermitRootLogin no\n", return_code=0)

    executor = SSHFallback()
    rule = _rule(check_type="ssh_config",
                 parameters={"key": "PermitRootLogin", "expected": "no"})
    result = evaluate(rule, executor)
    assert result.status == ResultStatus.PASS
    assert executor.commands == ["sshd -T", "cat -- /etc/ssh/sshd_config"]
