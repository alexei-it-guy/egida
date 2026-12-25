import pytest

from egida.core.models import (
    AuditRule,
    AuditTarget,
    PrivilegeLevel,
    PrivilegeMode,
    ResultStatus,
    TargetKind,
)
from egida.core.orchestrator import run_audit
from egida.execution.base import ENVIRONMENT_PREFIX, ExecutionResult
from tests.fakes import FakeHost, make_rule, ok

TARGET = AuditTarget(kind=TargetKind.SSH, host="web01", user="auditor")


def _rule(rule_id: str, privilege: PrivilegeLevel = PrivilegeLevel.NONE) -> AuditRule:
    return make_rule(rule_id, privilege=privilege, distributions=["debian"])


def _aslr(value: str = "2") -> dict[str, ExecutionResult]:
    return {
        "cat -- /proc/sys/kernel/randomize_va_space": ok(value),
        "sudo -n -- cat -- /proc/sys/kernel/randomize_va_space": ok(value),
    }


async def test_report_contains_remote_facts() -> None:
    report = await run_audit(TARGET, [_rule("kernel.aslr")], FakeHost(_aslr()))
    assert report.distribution == "Debian GNU/Linux 12 (bookworm)"
    assert report.kernel == "6.1.0-18-amd64"
    assert report.target_facts is not None
    assert report.target_facts.host_key_fingerprint == "ssh-ed25519 SHA256:fake"
    assert report.results[0].status == ResultStatus.PASS
    assert report.results[0].source == "ssh"
    assert report.results[0].privilege_level == PrivilegeLevel.USER


async def test_every_command_runs_with_fixed_locale_and_path() -> None:
    host = FakeHost(_aslr())
    await run_audit(TARGET, [_rule("kernel.aslr")], host)
    assert host.commands
    assert all(command.startswith(ENVIRONMENT_PREFIX + " ") for command in host.commands)


async def test_sudo_is_applied_inside_the_environment_prefix() -> None:
    host = FakeHost({**_aslr(), "sudo -n -v": ok("")})
    report = await run_audit(
        TARGET,
        [_rule("kernel.sudo", PrivilegeLevel.SUDO)],
        host,
        privilege_mode=PrivilegeMode.SUDO_ON_DEMAND,
        authorize=True,
    )
    assert report.results[0].status == ResultStatus.PASS
    assert report.results[0].privilege_level == PrivilegeLevel.SUDO
    assert (
        f"{ENVIRONMENT_PREFIX} sudo -n -- cat -- /proc/sys/kernel/randomize_va_space"
        in host.commands
    )


async def test_remote_root_uid_runs_privileged_rules_after_authorization() -> None:
    host = FakeHost(_aslr(), uid=0)
    report = await run_audit(
        TARGET,
        [_rule("kernel.root", PrivilegeLevel.ROOT)],
        host,
        privilege_mode=PrivilegeMode.SUDO_ON_DEMAND,
        authorize=True,
    )
    assert report.results[0].status == ResultStatus.PASS
    assert report.results[0].privilege_level == PrivilegeLevel.ROOT
    assert report.authorization_status == "authorized"
    assert not any("sudo" in command for command in host.commands)


async def test_remote_sudo_unavailable_keeps_rules_pending() -> None:
    report = await run_audit(
        TARGET,
        [_rule("kernel.sudo", PrivilegeLevel.SUDO)],
        FakeHost(_aslr()),
        privilege_mode=PrivilegeMode.SUDO_ON_DEMAND,
        authorize=True,
        prompt=False,
    )
    assert report.results[0].status == ResultStatus.NOT_CHECKED
    assert report.pending_rules == ["kernel.sudo"]
    assert report.authorization_status == "unavailable"


async def test_unsupported_remote_distribution_is_not_applicable() -> None:
    host = FakeHost(_aslr(), os_release='ID=rocky\nID_LIKE="rhel centos fedora"\n')
    report = await run_audit(TARGET, [_rule("kernel.aslr")], host)
    assert report.results[0].status == ResultStatus.NOT_APPLICABLE


async def test_discovery_and_rule_errors_are_listed() -> None:
    host = FakeHost(
        {
            "cat -- /proc/sys/kernel/randomize_va_space": ExecutionResult(
                command="", transport_error="SSH channel error: EOFError"
            )
        }
    )
    report = await run_audit(TARGET, [_rule("kernel.aslr")], host)
    assert report.results[0].status == ResultStatus.ERROR
    assert "kernel.aslr: SSH channel error: EOFError" in report.execution_errors


async def test_known_facts_skip_a_second_discovery() -> None:
    first = FakeHost(_aslr())
    report = await run_audit(TARGET, [_rule("kernel.aslr")], first)
    facts = report.target_facts
    assert facts is not None

    second = FakeHost(_aslr())
    again = await run_audit(TARGET, [_rule("kernel.aslr")], second, facts=facts)

    assert again.target_facts is facts
    assert all("os-release" not in command for command in second.commands)
    assert again.results[0].status == ResultStatus.PASS


async def test_the_sudo_password_comes_from_the_given_reader_not_the_terminal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def no_terminal(_prompt: str) -> str:
        raise AssertionError("the audit must not prompt on the terminal")

    monkeypatch.setattr("getpass.getpass", no_terminal)
    prompts: list[str] = []

    def reader(prompt: str) -> str:
        prompts.append(prompt)
        return "sudo-secret"

    host = FakeHost(_aslr(), sudo_password="sudo-secret")
    report = await run_audit(
        TARGET,
        [_rule("kernel.sudo", PrivilegeLevel.SUDO)],
        host,
        privilege_mode=PrivilegeMode.SUDO_ON_DEMAND,
        authorize=True,
        prompt=True,
        password_reader=reader,
    )
    assert len(prompts) == 1
    assert report.results[0].status == ResultStatus.PASS
    assert report.results[0].privilege_level == PrivilegeLevel.SUDO
