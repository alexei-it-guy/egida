"""doas elevation: only ``doas -n``, never a password; chosen when the host has no sudo."""

from pathlib import Path

import pytest

from egida.core.models import (
    AuditTarget,
    PrivilegeLevel,
    PrivilegeMode,
    ResultStatus,
    TargetKind,
)
from egida.core.orchestrator import run_audit
from egida.execution.base import ENVIRONMENT_PREFIX, EnvironmentExecutor, ExecutionResult
from egida.privileges import doas
from egida.privileges.manager import AuthorizationMethod, AuthorizationStatus, PrivilegeManager
from egida.remediation.models import ChangeStatus
from egida.remediation.session import ApplyError, remediate
from egida.rules.loader import load_rules
from tests.fake_linux import FakeLinux, File

ROOT = Path(__file__).parents[2]
CATALOGUE = {rule.id: rule for rule in load_rules(ROOT / "data" / "rules")}
KPTR = CATALOGUE["kernel.kptr-restricted"]


def host(**options: object) -> FakeLinux:
    return FakeLinux(
        {
            "/etc/crontab": File("SHELL=/bin/sh\n", "644"),
            "/etc/ssh/sshd_config": File("PermitRootLogin yes\n", "600"),
        },
        {"kernel.kptr_restrict": "0"},
        uid=1000,
        **options,  # type: ignore[arg-type]
    )


def manager(
    fake: FakeLinux, mode: PrivilegeMode = PrivilegeMode.SUDO_ON_DEMAND
) -> PrivilegeManager:
    def no_password(_prompt: str) -> str:
        raise AssertionError("doas must never ask for a password")

    return PrivilegeManager(
        mode,
        EnvironmentExecutor(fake),
        target_uid=1000,
        password_reader=no_password,
        tools=["doas", "cat"],
        target_user="auditor",
    )


def _result(stderr: str, code: int = 1) -> ExecutionResult:
    return ExecutionResult(command="x", stderr=stderr, return_code=code)


@pytest.mark.parametrize(
    ("stderr", "denied", "missing"),
    [
        ("doas: Authentication required\n", True, False),
        ("doas: Operation not permitted\n", True, False),
        ("doas: nosuchcmd: command not found\n", False, True),
        ("cat: /etc/shadow: Permission denied\n", False, False),
    ],
)
def test_doas_failures_are_told_apart_from_the_command(
    stderr: str, denied: bool, missing: bool
) -> None:
    classified = doas.classify(_result(stderr))
    assert (classified.privilege_denied, classified.command_missing) == (denied, missing)
    assert doas.classify(_result(stderr, 0)) == _result(stderr, 0)


def test_sudo_is_kept_when_the_host_has_it() -> None:
    assert PrivilegeManager(tools=["doas", "sudo"]).elevator == "sudo"
    assert PrivilegeManager(tools=[]).elevator == "sudo"
    assert PrivilegeManager(tools=["doas"]).elevator == "doas"


async def test_doas_nopass_authorizes_and_prefixes_commands() -> None:
    fake = host(doas="nopass")
    privileges = manager(fake)
    assert await privileges.authorize(prompt=True) == AuthorizationStatus.AUTHORIZED
    assert privileges.method == AuthorizationMethod.DOAS
    executor = privileges.privileged_executor(EnvironmentExecutor(fake))
    result = await executor.run("sysctl -n kernel.kptr_restrict")
    assert result.stdout == "0\n"
    assert fake.commands[-1] == f"{ENVIRONMENT_PREFIX} doas -n -- sysctl -n kernel.kptr_restrict"
    assert privileges.wrap("id -u") == "doas -n -- id -u"


@pytest.mark.parametrize(
    ("setting", "status", "message"),
    [
        ("password", AuthorizationStatus.UNAVAILABLE, "on a terminal, which EGIDA never uses"),
        (None, AuthorizationStatus.DENIED, "doas does not allow this user"),
    ],
)
async def test_doas_that_needs_a_password_or_refuses_is_explained(
    setting: str | None, status: AuthorizationStatus, message: str
) -> None:
    fake = host(doas=setting)
    privileges = manager(fake)
    assert await privileges.authorize(prompt=True) == status
    assert privileges.detail is not None
    assert message in privileges.detail
    assert "permit nopass auditor as root" in privileges.detail
    assert all("doas -S" not in command for command in fake.commands)


async def test_restricted_administrator_needs_sudo() -> None:
    privileges = manager(host(doas="nopass"), PrivilegeMode.RESTRICTED_ADMINISTRATOR)
    assert await privileges.authorize() == AuthorizationStatus.UNAVAILABLE
    assert "sudoers allowlist" in (privileges.detail or "")


async def test_audit_runs_privileged_rules_through_doas() -> None:
    fake = host(doas="nopass")
    target = AuditTarget(kind=TargetKind.SSH, host="alpine01", user="auditor")
    report = await run_audit(
        target,
        [CATALOGUE["ssh.root-login-disabled"], KPTR],
        fake,
        privilege_mode=PrivilegeMode.SUDO_ON_DEMAND,
        authorize=True,
    )
    assert report.authorization_method == AuthorizationMethod.DOAS
    statuses = {result.rule_id: result for result in report.results}
    assert statuses["kernel.kptr-restricted"].status == ResultStatus.FAIL
    # sshd -T needs root: it ran through doas and found the setting, not NOT_CHECKED.
    assert statuses["ssh.root-login-disabled"].status == ResultStatus.FAIL
    privileged = [
        result for result in report.results if result.privilege_level == PrivilegeLevel.SUDO
    ]
    assert privileged, "a rule should have run with elevation"
    assert any(" doas -n -- " in command for command in fake.commands)
    assert not any("sudo" in command for command in fake.commands)


async def test_apply_writes_through_doas() -> None:
    fake = host(doas="nopass")
    session = await remediate(fake, [KPTR], host="alpine01", apply=True)
    assert session.run is not None
    (change,) = session.run.changes
    assert change.status == ChangeStatus.APPLIED
    assert fake.sysctl["kernel.kptr_restrict"] == "1"
    writes = [command for command in fake.commands if "tee" in command]
    assert writes and all(" doas -n -- " in command for command in writes)


async def test_apply_refuses_a_doas_limited_to_some_commands() -> None:
    fake = host(doas="limited")
    with pytest.raises(ApplyError, match="permit nopass admin as root"):
        await remediate(fake, [KPTR], host="alpine01", apply=True)
    assert fake.sysctl["kernel.kptr_restrict"] == "0"
