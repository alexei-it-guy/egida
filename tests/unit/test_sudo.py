import pytest

from egida.core.models import (
    AuditRule,
    AuditTarget,
    PrivilegeLevel,
    PrivilegeMode,
    ResultStatus,
    TargetFacts,
    TargetKind,
)
from egida.core.orchestrator import run_audit
from egida.execution.base import ENVIRONMENT_PREFIX, ExecutionResult, Executor
from egida.privileges.manager import AuthorizationMethod, AuthorizationStatus, PrivilegeManager
from egida.privileges.sudo import NONINTERACTIVE_PREFIX, PASSWORD_PREFIX, SudoExecutor, classify
from egida.privileges.sudoers import privileged_commands, render_sudoers
from tests.fakes import FakeHost, make_rule, ok, refused, returns

TARGET = AuditTarget(kind=TargetKind.SSH, host="web01", user="auditor")
PASSWORD = "correct horse"
ASLR = "cat -- /proc/sys/kernel/randomize_va_space"
SHADOW = "stat -c %a -- /etc/shadow"


def _rule(
    rule_id: str,
    privilege: PrivilegeLevel = PrivilegeLevel.SUDO,
    *,
    command: str = ASLR,
    expect: dict[str, object] | None = None,
) -> AuditRule:
    return make_rule(rule_id, privilege=privilege, command=command, expect=expect)


def _prompt(monkeypatch: pytest.MonkeyPatch, answer: str = PASSWORD) -> list[str]:
    prompts: list[str] = []

    def reader(prompt: str) -> str:
        prompts.append(prompt)
        return answer

    monkeypatch.setattr("egida.privileges.manager.getpass.getpass", reader)
    return prompts


def _never_prompt(monkeypatch: pytest.MonkeyPatch) -> None:
    def reader(_prompt: str) -> str:
        raise AssertionError("password prompt must not be shown")

    monkeypatch.setattr("egida.privileges.manager.getpass.getpass", reader)


async def test_remote_password_goes_only_through_stdin(monkeypatch: pytest.MonkeyPatch) -> None:
    prompts = _prompt(monkeypatch)
    host = FakeHost({f"sudo -n -- {ASLR}": ok("2")}, sudo_password=PASSWORD)
    report = await run_audit(
        TARGET,
        [_rule("kernel.sudo")],
        host,
        privilege_mode=PrivilegeMode.SUDO_ON_DEMAND,
        authorize=True,
        prompt=True,
    )
    assert prompts and "auditor@web01" in prompts[0]
    assert report.results[0].status == ResultStatus.PASS
    assert report.results[0].execution_method == AuthorizationMethod.PASSWORD.value
    assert report.authorization_method == AuthorizationMethod.PASSWORD.value
    assert f"{ENVIRONMENT_PREFIX} sudo -S -k -p '' -- {ASLR}" in host.commands
    assert all(PASSWORD not in command for command in host.commands)
    assert PASSWORD not in report.model_dump_json()


async def test_password_is_discarded_when_sudo_reuses_its_ticket(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _prompt(monkeypatch)
    manager = PrivilegeManager(PrivilegeMode.SUDO_ON_DEMAND, FakeHost(sudo_password=PASSWORD))
    answers = iter([False, True])
    monkeypatch.setattr(manager, "sudo_available", returns(lambda: next(answers)))
    assert await manager.authorize(prompt=True) == AuthorizationStatus.AUTHORIZED
    assert manager.method == AuthorizationMethod.NONINTERACTIVE
    assert manager._credential() is None


async def test_close_drops_the_password(monkeypatch: pytest.MonkeyPatch) -> None:
    _prompt(monkeypatch)
    manager = PrivilegeManager(PrivilegeMode.SUDO_ON_DEMAND, FakeHost(sudo_password=PASSWORD))
    await manager.authorize(prompt=True)
    assert manager._credential() == PASSWORD
    manager.close()
    assert manager._credential() is None


async def test_wrong_password_keeps_rules_pending(monkeypatch: pytest.MonkeyPatch) -> None:
    _prompt(monkeypatch, "wrong")
    report = await run_audit(
        TARGET,
        [_rule("kernel.sudo")],
        FakeHost(sudo_password=PASSWORD),
        privilege_mode=PrivilegeMode.SUDO_ON_DEMAND,
        authorize=True,
        prompt=True,
    )
    assert report.results[0].status == ResultStatus.NOT_CHECKED
    assert report.pending_rules == ["kernel.sudo"]
    assert report.authorization_status == "denied"
    assert report.authorization_detail == "sudo rejected the password"


async def test_requiretty_is_reported_as_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    _prompt(monkeypatch)
    manager = PrivilegeManager(PrivilegeMode.SUDO_ON_DEMAND, _TtyHost())
    assert await manager.authorize(prompt=True) == AuthorizationStatus.UNAVAILABLE
    assert "requiretty" in (manager.detail or "")


class _TtyHost(FakeHost):
    async def run(
        self, command: str, *, timeout: float = 10.0, stdin: str | None = None
    ) -> ExecutionResult:
        if command == "sudo -S -p '' -v":
            return refused("sudo: sorry, you must have a tty to run sudo")
        return await super().run(command, timeout=timeout, stdin=stdin)


async def test_non_interactive_never_prompts(monkeypatch: pytest.MonkeyPatch) -> None:
    _never_prompt(monkeypatch)
    report = await run_audit(
        TARGET,
        [_rule("kernel.sudo")],
        FakeHost(),
        privilege_mode=PrivilegeMode.SUDO_ON_DEMAND,
        authorize=True,
        prompt=False,
    )
    assert report.results[0].status == ResultStatus.NOT_CHECKED
    assert report.authorization_status == "unavailable"


async def test_allowlist_mode_runs_allowed_commands_and_marks_others_not_checked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _never_prompt(monkeypatch)
    host = FakeHost(
        {"sudo -n -l": ok("(root) NOPASSWD: EGIDA_AUDIT"), f"sudo -n -- {ASLR}": ok("2")}
    )
    shadow = _rule(
        "filesystem.shadow",
        command="stat -c %a -- /etc/shadow",
        expect={"operator": "mode_within", "value": "640"},
    )
    report = await run_audit(
        TARGET,
        [_rule("kernel.sudo"), shadow],
        host,
        privilege_mode=PrivilegeMode.RESTRICTED_ADMINISTRATOR,
        authorize=True,
        prompt=True,
    )
    by_id = {result.rule_id: result for result in report.results}
    assert report.authorization_method == AuthorizationMethod.ALLOWLIST.value
    assert by_id["kernel.sudo"].status == ResultStatus.PASS
    assert by_id["filesystem.shadow"].status == ResultStatus.NOT_CHECKED
    assert by_id["filesystem.shadow"].limitation == "sudo did not authorize this command"
    assert report.pending_rules == ["filesystem.shadow"]


async def test_allowlist_mode_without_sudoers_entry_is_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _never_prompt(monkeypatch)
    report = await run_audit(
        TARGET,
        [_rule("kernel.sudo")],
        FakeHost(),
        privilege_mode=PrivilegeMode.RESTRICTED_ADMINISTRATOR,
        authorize=True,
        prompt=True,
    )
    assert report.authorization_status == "unavailable"
    assert "egida privileges sudoers" in (report.authorization_detail or "")


def test_sudo_command_not_found_is_missing_not_fail() -> None:
    result = classify(refused("sudo: ufw: command not found"))
    assert result.command_missing is True
    assert result.privilege_denied is False


def test_audited_command_errors_are_not_sudo_refusals() -> None:
    result = classify(refused("stat: cannot statx '/etc/x': No such file or directory"))
    assert result.privilege_denied is False


def test_sudoers_contains_only_privileged_commands_with_absolute_paths() -> None:
    rules = [
        _rule("kernel.user", PrivilegeLevel.USER),
        _rule("kernel.sudo"),
        _rule("fs.shadow", command="stat -c %a -- /etc/shadow"),
    ]
    text = render_sudoers("auditor", privileged_commands(rules))
    assert "/usr/bin/cat -- /proc/sys/kernel/randomize_va_space" in text
    assert "/usr/bin/stat -c %a -- /etc/shadow" in text
    assert "auditor ALL=(root) NOPASSWD: EGIDA_AUDIT" in text
    assert "Defaults!EGIDA_AUDIT !requiretty" in text
    assert text.count("/usr/bin/cat") == 1


def test_sudoers_uses_discovered_paths_and_installed_firewall_only() -> None:
    facts = TargetFacts(
        tools_probed=True,
        available_tools=["nft", "cat"],
        tool_paths={"nft": "/sbin/nft", "cat": "/bin/cat"},
    )
    firewall = make_rule(
        "network.firewall",
        privilege=PrivilegeLevel.SUDO,
        check={
            "command": "ufw status",
            "expect": {"operator": "contains", "value": "Status: active"},
            "fallback": {
                "command": "nft list ruleset",
                "expect": {"operator": "regex", "value": "hook input"},
                "fallback": {
                    "command": "iptables -S",
                    "parse": "lines",
                    "expect": {"operator": "any_regex", "value": ["^-P INPUT DROP"]},
                },
            },
        },
    )
    text = render_sudoers("auditor", privileged_commands([firewall], facts), facts.tool_paths)
    assert "/sbin/nft list ruleset" in text
    assert "ufw" not in text
    assert "iptables" not in text


def test_sudoers_escapes_special_characters() -> None:
    rule = _rule("fs.odd", command="test -e /etc/a,b:c=d")
    assert "/usr/bin/test -e /etc/a\\,b\\:c\\=d" in render_sudoers(
        "auditor", privileged_commands([rule])
    )


@pytest.mark.parametrize("user", ["bad user", "root;ALL", "", "a" * 40, "ALL=(ALL)"])
def test_sudoers_rejects_invalid_user_names(user: str) -> None:
    with pytest.raises(ValueError):
        render_sudoers(user, [SHADOW])


def test_sudoers_rejects_arguments_with_whitespace() -> None:
    rule = _rule("fs.space", command="test -e '/etc/with space'")
    with pytest.raises(ValueError):
        render_sudoers("auditor", privileged_commands([rule]))


class _Sudo(Executor):
    """Answers ``sudo -n`` with ``first``, anything else with success; records stdin."""

    remote = True
    host_key_fingerprint = None

    def __init__(self, first: ExecutionResult) -> None:
        self.first = first
        self.calls: list[tuple[str, str | None]] = []

    async def run(
        self, command: str, *, timeout: float = 10.0, stdin: str | None = None
    ) -> ExecutionResult:
        self.calls.append((command, stdin))
        if command.startswith(NONINTERACTIVE_PREFIX):
            return self.first.model_copy(update={"command": command})
        return ok("").model_copy(update={"command": command})


async def _run_with_password(first: ExecutionResult) -> tuple[ExecutionResult, _Sudo]:
    inner = _Sudo(first)
    result = await SudoExecutor(inner, lambda: PASSWORD).run("tee -- /etc/x", stdin="data\n")
    return result, inner


async def test_with_a_ticket_or_nopasswd_the_password_is_never_sent() -> None:
    result, inner = await _run_with_password(ok(""))
    assert result.return_code == 0
    assert inner.calls == [(f"{NONINTERACTIVE_PREFIX}tee -- /etc/x", "data\n")]


async def test_the_password_goes_only_where_sudo_asked_for_it_and_with_k() -> None:
    result, inner = await _run_with_password(refused("sudo: a password is required"))
    assert result.return_code == 0
    assert inner.calls[1] == (f"{PASSWORD_PREFIX}tee -- /etc/x", f"{PASSWORD}\ndata\n")
    assert PASSWORD_PREFIX.startswith("sudo -S -k ")  # -k: sudo always reads the line


@pytest.mark.parametrize(
    "first",
    [
        refused("tee: /etc/x: Read-only file system"),  # the command ran and failed
        refused("sudo: auditor is not allowed to execute '/usr/bin/tee' as root"),
        ExecutionResult(command="", return_code=None, timed_out=True),
    ],
)
async def test_any_other_outcome_is_returned_without_sending_the_password(
    first: ExecutionResult,
) -> None:
    _result, inner = await _run_with_password(first)
    assert len(inner.calls) == 1
    assert all(PASSWORD not in (stdin or "") for _command, stdin in inner.calls)
