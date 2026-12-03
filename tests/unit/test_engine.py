"""Engine semantics: how command outcomes map to statuses."""

from typing import Any

from egida.core.engine import commands_for, evaluate
from egida.core.models import AuditRule, ResultStatus, TargetFacts
from egida.execution.base import ExecutionResult, Executor
from tests.fakes import ASLR_COMMAND, make_rule


class Scripted(Executor):
    """Answer by exact command; anything else is 'command not found'."""

    def __init__(self, responses: dict[str, ExecutionResult]) -> None:
        self.responses = responses
        self.commands: list[str] = []

    async def run(
        self, command: str, *, timeout: float = 10.0, stdin: str | None = None
    ) -> ExecutionResult:
        self.commands.append(command)
        response = self.responses.get(command)
        if response is None:
            return ExecutionResult(command=command, return_code=127, stderr="not found")
        return response.model_copy(update={"command": command})


def out(stdout: str = "", code: int = 0, **extra: Any) -> ExecutionResult:
    return ExecutionResult(command="", stdout=stdout, return_code=code, **extra)


def facts(**overrides: Any) -> TargetFacts:
    values: dict[str, Any] = {
        "distribution_id": "debian",
        "distribution_version": "12",
        "tools_probed": True,
        "available_tools": ["cat", "getent", "ss", "stat", "sshd", "systemctl", "test", "ufw"],
        "init_system": "systemd",
    }
    values.update(overrides)
    return TargetFacts(**values)


SSH_RULE = make_rule(
    "ssh.root",
    optional=True,
    check={
        "command": "sshd -T",
        "if_missing": "not_applicable",
        "parse": "key_value",
        "expect": {"key": "PermitRootLogin", "operator": "equals", "value": "no"},
        "note": "effective",
        "fallback": {
            "command": "cat -- /etc/ssh/sshd_config",
            "parse": "key_value",
            "expect": {"key": "permitrootlogin", "operator": "equals", "value": "no"},
            "note": "file",
        },
    },
)


async def test_matching_output_passes() -> None:
    result = await evaluate(make_rule(), Scripted({ASLR_COMMAND: out("2\n")}))
    assert result.status == ResultStatus.PASS


async def test_non_matching_output_fails_with_evidence() -> None:
    result = await evaluate(make_rule(), Scripted({ASLR_COMMAND: out("0\n")}))
    assert (result.status, result.evidence) == (ResultStatus.FAIL, "0")


async def test_command_not_found_is_error_not_fail() -> None:
    result = await evaluate(make_rule(), Scripted({}))
    assert result.status == ResultStatus.ERROR


async def test_optional_rule_with_missing_command_is_not_applicable() -> None:
    result = await evaluate(make_rule(optional=True), Scripted({}))
    assert result.status == ResultStatus.NOT_APPLICABLE


async def test_transport_error_timeout_and_not_executable_are_errors() -> None:
    for broken in (
        ExecutionResult(command="", transport_error="channel lost"),
        ExecutionResult(command="", timed_out=True),
        out(code=126),
    ):
        rule = make_rule(optional=True)
        result = await evaluate(rule, Scripted({ASLR_COMMAND: broken}))
        assert result.status == ResultStatus.ERROR


async def test_sudo_refusal_is_not_checked() -> None:
    refused = ExecutionResult(
        command="", return_code=1, stderr="sudo: a password is required", privilege_denied=True
    )
    result = await evaluate(make_rule(), Scripted({ASLR_COMMAND: refused}))
    assert result.status == ResultStatus.NOT_CHECKED


async def test_unexpected_exit_code_is_error_not_fail() -> None:
    failed = ExecutionResult(command="", return_code=1, stderr="cat: Permission denied")
    result = await evaluate(make_rule(), Scripted({ASLR_COMMAND: failed}))
    assert result.status == ResultStatus.ERROR
    assert result.error == "cat: Permission denied"


async def test_declared_exit_code_is_judged() -> None:
    rule = make_rule(
        check={
            "command": "systemctl is-active auditd",
            "parse": "first_line",
            "ok_exit_codes": [0, 3],
            "expect": {"operator": "equals", "value": "active"},
        }
    )
    result = await evaluate(rule, Scripted({"systemctl is-active auditd": out("inactive\n", 3)}))
    assert result.status == ResultStatus.FAIL


async def test_not_applicable_exit_code() -> None:
    rule = make_rule(
        check={"command": "ufw status", "collect": True, "not_applicable_exit_codes": [4]}
    )
    result = await evaluate(rule, Scripted({"ufw status": out("", 4)}))
    assert result.status == ResultStatus.NOT_APPLICABLE


async def test_collect_is_manual_with_evidence() -> None:
    rule = make_rule(check={"command": "getent group", "collect": True})
    result = await evaluate(rule, Scripted({"getent group": out("sudo:x:27:alice\n")}))
    assert (result.status, result.evidence) == (ResultStatus.MANUAL, "sudo:x:27:alice")


async def test_unsupported_distribution_is_not_applicable() -> None:
    rule = make_rule(distributions=["rhel"])
    result = await evaluate(rule, Scripted({}), facts=facts())
    assert result.status == ResultStatus.NOT_APPLICABLE


async def test_unknown_distribution_still_evaluates_with_limitation() -> None:
    rule = make_rule(distributions=["debian"])
    executor = Scripted({ASLR_COMMAND: out("2")})
    result = await evaluate(rule, executor, facts=facts(distribution_id=None))
    assert result.status == ResultStatus.PASS
    assert result.limitation == "target distribution could not be identified"


async def test_missing_tool_from_facts_skips_execution() -> None:
    executor = Scripted({})
    result = await evaluate(make_rule(), executor, facts=facts(available_tools=["ss"]))
    assert result.status == ResultStatus.ERROR
    assert executor.commands == []


async def test_effective_sshd_configuration_is_preferred() -> None:
    executor = Scripted({"sshd -T": out("port 22\npermitrootlogin no\n")})
    result = await evaluate(SSH_RULE, executor, facts=facts())
    assert (result.status, result.evidence, result.limitation) == (
        ResultStatus.PASS,
        "PermitRootLogin no",
        "effective",
    )
    assert executor.commands == ["sshd -T"]


async def test_fallback_runs_when_primary_fails() -> None:
    executor = Scripted(
        {
            "sshd -T": out("", 1, stderr="sshd: no hostkeys available"),
            "cat -- /etc/ssh/sshd_config": out("# PermitRootLogin no\nPermitRootLogin yes\n"),
        }
    )
    result = await evaluate(SSH_RULE, executor, facts=facts())
    assert (result.status, result.evidence, result.limitation) == (
        ResultStatus.FAIL,
        "permitrootlogin yes",
        "file",
    )


async def test_missing_key_is_reported_and_fails_by_default() -> None:
    executor = Scripted({"sshd -T": out("port 22\n")})
    result = await evaluate(SSH_RULE, executor, facts=facts())
    assert (result.status, result.evidence) == (ResultStatus.FAIL, "PermitRootLogin is not set")


async def test_if_missing_not_applicable_skips_fallback() -> None:
    executor = Scripted({})
    result = await evaluate(SSH_RULE, executor, facts=facts(available_tools=["cat"]))
    assert result.status == ResultStatus.NOT_APPLICABLE
    assert executor.commands == []


async def test_variant_is_chosen_by_distribution() -> None:
    rule = make_rule(
        check=[
            {
                "when": ["debian"],
                "command": "dpkg-query -W -f ${Status} -- auditd",
                "ok_exit_codes": [0, 1],
                "expect": {"operator": "contains", "value": "install ok installed"},
            },
            {
                "when": ["rhel"],
                "command": "rpm -q -- audit",
                "parse": "exit_code",
                "expect": {"operator": "equals", "value": 0},
            },
        ]
    )
    rocky = facts(distribution_id="rocky", distribution_like=["rhel", "centos", "fedora"])
    executor = Scripted({"rpm -q -- audit": out("package audit is not installed", 1)})
    result = await evaluate(rule, executor, facts=rocky.model_copy(update={"tools_probed": False}))
    assert result.status == ResultStatus.FAIL
    assert executor.commands == ["rpm -q -- audit"]
    no_variant = await evaluate(rule, Scripted({}), facts=facts(distribution_id="alpine"))
    assert no_variant.status == ResultStatus.NOT_APPLICABLE


async def test_init_mismatch_is_not_applicable() -> None:
    rule = make_rule(
        check={
            "command": "systemctl is-active auditd",
            "init": "systemd",
            "expect": {"operator": "equals", "value": "active"},
        }
    )
    result = await evaluate(rule, Scripted({}), facts=facts(init_system="openrc"))
    assert result.status == ResultStatus.NOT_APPLICABLE


async def test_evidence_and_errors_are_sanitized() -> None:
    hashed = "root:$6$salt$" + "a" * 86 + ":19000:0:99999:7:::"
    result = await evaluate(make_rule(), Scripted({ASLR_COMMAND: out(hashed)}))
    assert "$6$" not in result.evidence
    failed = await evaluate(
        make_rule(),
        Scripted({ASLR_COMMAND: ExecutionResult(command="", transport_error="token=abc123")}),
    )
    assert failed.error is not None and "abc123" not in failed.error


async def test_rule_built_in_code_with_unsafe_command_is_error() -> None:
    rule = AuditRule.model_validate(
        {
            "id": "unsafe.rule",
            "title": "x",
            "category": "x",
            "severity": "high",
            "check": {"command": "rm -rf /", "collect": True},
        }
    )
    executor = Scripted({})
    result = await evaluate(rule, executor)
    assert result.status == ResultStatus.ERROR
    assert executor.commands == []


def test_commands_for_lists_the_variant_chain() -> None:
    assert commands_for(SSH_RULE, facts()) == ["sshd -T", "cat -- /etc/ssh/sshd_config"]


async def test_commands_are_shell_quoted_for_ssh() -> None:
    """SSH passes the command line to the remote shell; ${Status} must not expand."""
    rule = make_rule(
        check={
            "command": "dpkg-query -W -f ${Status} -- auditd",
            "ok_exit_codes": [0, 1],
            "expect": {"operator": "contains", "value": "install ok installed"},
        }
    )
    executor = Scripted({"dpkg-query -W -f '${Status}' -- auditd": out("install ok installed")})
    result = await evaluate(rule, executor)
    assert result.status == ResultStatus.PASS
    assert executor.commands == ["dpkg-query -W -f '${Status}' -- auditd"]
