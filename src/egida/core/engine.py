import re
import shlex
from decimal import Decimal, InvalidOperation

from egida.core.models import AuditResult, AuditRule, PrivilegeLevel, ResultStatus, TargetFacts
from egida.evidence.sanitizer import sanitize
from egida.execution.base import EXIT_COMMAND_NOT_EXECUTABLE, ExecutionResult, Executor
from egida.execution.command import TRUSTED_COMMANDS, executable_of

MAX_EVIDENCE = 4000
FIREWALL_COMMAND_KEYS = ("firewall_ufw", "firewall_nft", "firewall_iptables")


def _quoted(rule: AuditRule, name: str) -> str:
    return shlex.quote(str(rule.parameters.get(name, "")))


def commands_for(rule: AuditRule, facts: TargetFacts | None = None) -> list[str]:
    """Fixed read-only commands a rule may run; also used to build sudoers allowlists."""
    return _commands_for(rule, facts)


def _commands_for(rule: AuditRule, facts: TargetFacts | None) -> list[str]:
    params = rule.parameters
    if rule.check_type == "collection":
        if "command_key" in params:
            command = TRUSTED_COMMANDS.get(str(params["command_key"]))
            return [command] if command else []
        if params.get("path"):
            return [f"cat -- {_quoted(rule, 'path')}"]
        return []
    if rule.check_type == "command_output":
        key = str(params.get("command_key", ""))
        if key == "firewall":
            return [TRUSTED_COMMANDS[item] for item in FIREWALL_COMMAND_KEYS]
        if key == "listening_ports":
            if (
                facts is not None
                and facts.tools_probed
                and not facts.has_tool("ss")
                and facts.has_tool("netstat")
            ):
                return [TRUSTED_COMMANDS["listening_ports_netstat"]]
        command = TRUSTED_COMMANDS.get(key)
        return [command] if command else []
    if rule.check_type == "file_exists":
        return [f"test -e {_quoted(rule, 'path')}"]
    if rule.check_type == "file_permissions":
        return [f"stat -c %a -- {_quoted(rule, 'path')}"]
    if rule.check_type == "file_content":
        return [f"cat -- {_quoted(rule, 'path')}"]
    if rule.check_type == "service_status":
        return [f"systemctl is-active {_quoted(rule, 'service')}"]
    if rule.check_type == "package_installed":
        package = _quoted(rule, "package")
        if facts is not None:
            if facts.package_manager == "rpm":
                return [f"rpm -q -- {package}"]
            if facts.package_manager == "apk":
                return [f"apk info --exists -- {package}"]
            if facts.package_manager not in {None, "dpkg"}:
                return []
        return [f"dpkg-query -W -f '${{Status}}' -- {package}"]
    if rule.check_type == "sysctl_value":
        return [f"sysctl -n {_quoted(rule, 'key')}"]
    if rule.check_type == "ssh_config":
        return [
            TRUSTED_COMMANDS["ssh_config_effective"],
            TRUSTED_COMMANDS["ssh_config_file"],
        ]
    return []


def _matches(rule: AuditRule, output: str, return_code: int | None) -> bool:
    if rule.check_type == "file_exists":
        return return_code == 0
    if rule.check_type == "package_installed":
        return return_code == 0
    if rule.check_type == "ssh_config":
        key = str(rule.parameters.get("key", "")).lower()
        ssh_expected = str(rule.parameters.get("expected", "")).lower()
        return any(line.lower().split() == [key, ssh_expected] for line in output.splitlines())
    text = output.strip()
    values = [str(value) for value in rule.expected_values]
    if rule.operator == "equals":
        return text in values
    if rule.operator == "not_equals":
        return text not in values
    if rule.operator == "contains":
        return any(value in text for value in values)
    if rule.operator == "not_contains":
        return all(value not in text for value in values)
    if rule.operator == "in":
        return text in values
    if rule.operator == "not_in":
        return text not in values
    if rule.operator == "regex":
        try:
            return any(re.search(pattern, text) is not None for pattern in values)
        except re.error:
            return False
    return _matches_numeric(text, values, rule.operator)


def _matches_numeric(text: str, expected: list[str], operator: str) -> bool:
    if operator not in {"numeric_gt", "numeric_gte", "numeric_lt", "numeric_lte"}:
        return False
    try:
        actual = Decimal(text)
        limits = [Decimal(value) for value in expected]
    except (InvalidOperation, ValueError):
        return False
    comparisons = {
        "numeric_gt": lambda actual, limit: actual > limit,
        "numeric_gte": lambda actual, limit: actual >= limit,
        "numeric_lt": lambda actual, limit: actual < limit,
        "numeric_lte": lambda actual, limit: actual <= limit,
    }
    return any(comparisons[operator](actual, limit) for limit in limits)


def _evidence(rule: AuditRule, output: str) -> str:
    """Keep only what a reviewer needs and never keep secrets."""
    text = output.strip()
    if rule.check_type == "file_content":
        expected = [str(value) for value in rule.expected_values]
        lines = [line for line in text.splitlines() if any(value in line for value in expected)]
        text = "\n".join(lines) if lines else "(no matching lines)"
    elif rule.check_type == "ssh_config":
        key = str(rule.parameters.get("key", "")).lower()
        lines = [
            line.strip()
            for line in text.splitlines()
            if line.strip().lstrip("#").strip().lower().split()[:1] == [key]
        ]
        text = "\n".join(lines) if lines else f"{rule.parameters.get('key')} is not set"
    return sanitize(text)[:MAX_EVIDENCE]


def _result(
    rule: AuditRule,
    status: ResultStatus,
    level: PrivilegeLevel,
    *,
    evidence: str = "",
    error: str | None = None,
    limitation: str | None = None,
) -> AuditResult:
    return AuditResult(
        rule_id=rule.id,
        status=status,
        privilege_level=level,
        evidence=evidence,
        error=sanitize(error) if error else None,
        limitation=limitation,
    )


def _unavailable(rule: AuditRule, level: PrivilegeLevel, reason: str) -> AuditResult:
    if rule.parameters.get("optional"):
        return _result(rule, ResultStatus.NOT_APPLICABLE, level, error=reason)
    return _result(rule, ResultStatus.ERROR, level, error=reason)


async def _run_first_available(commands: list[str], executor: Executor) -> ExecutionResult:
    result = await executor.run(commands[0])
    for command in commands[1:]:
        if result.return_code == 0:
            break
        result = await executor.run(command)
    return result


async def evaluate(
    rule: AuditRule,
    executor: Executor,
    privilege_level: PrivilegeLevel = PrivilegeLevel.NONE,
    facts: TargetFacts | None = None,
) -> AuditResult:
    limitation: str | None = None
    if facts is not None:
        supported = facts.matches_distribution(rule.supported_distributions)
        if supported is False:
            return _result(
                rule,
                ResultStatus.NOT_APPLICABLE,
                privilege_level,
                limitation=f"rule does not support {facts.distribution}",
            )
        if supported is None:
            limitation = "target distribution could not be identified"
        if rule.check_type == "service_status" and facts.init_system == "other":
            return _result(
                rule,
                ResultStatus.NOT_APPLICABLE,
                privilege_level,
                limitation="service status requires systemd",
            )

    commands = _commands_for(rule, facts)
    if not commands:
        if rule.check_type == "collection":
            if rule.parameters.get("command_key"):
                return _result(
                    rule,
                    ResultStatus.ERROR,
                    privilege_level,
                    error="no registered read-only collection command",
                )
            return _result(
                rule,
                ResultStatus.ERROR,
                privilege_level,
                error="collection requires command_key or path",
            )
        if rule.check_type == "package_installed" and facts is not None:
            return _result(
                rule,
                ResultStatus.NOT_APPLICABLE,
                privilege_level,
                limitation=f"package manager {facts.package_manager} not supported",
            )
        return _result(
            rule, ResultStatus.ERROR, privilege_level, error="no registered read-only handler"
        )

    if facts is not None:
        present = [command for command in commands if facts.has_tool(executable_of(command))]
        if not present:
            missing = ", ".join(sorted({executable_of(command) for command in commands}))
            return _unavailable(
                rule, privilege_level, f"required tool not available on target: {missing}"
            )
        commands = present

    result = await _run_first_available(commands, executor)
    if result.timed_out:
        return _result(rule, ResultStatus.ERROR, privilege_level, error="timed out")
    if result.transport_error:
        return _result(rule, ResultStatus.ERROR, privilege_level, error=result.transport_error)
    if result.privilege_denied:
        return _result(
            rule,
            ResultStatus.NOT_CHECKED,
            privilege_level,
            error=result.stderr.strip().splitlines()[0]
            if result.stderr.strip()
            else "sudo refused the command",
            limitation="sudo did not authorize this command",
        )
    if result.unavailable:
        return _unavailable(
            rule, privilege_level, result.stderr.strip() or "command not available on target"
        )
    if result.return_code is None:
        return _result(
            rule,
            ResultStatus.ERROR,
            privilege_level,
            error=result.stderr.strip() or "command could not be executed",
        )
    if result.return_code == EXIT_COMMAND_NOT_EXECUTABLE:
        return _result(
            rule,
            ResultStatus.ERROR,
            privilege_level,
            error="command could not be executed (permission denied)",
        )
    if result.return_code != 0 and rule.parameters.get("optional"):
        return _result(
            rule,
            ResultStatus.NOT_APPLICABLE,
            privilege_level,
            evidence=sanitize(result.stderr.strip())[:MAX_EVIDENCE],
            limitation=limitation,
        )
    if rule.check_type == "collection":
        if result.return_code != 0:
            return _result(
                rule,
                ResultStatus.ERROR,
                privilege_level,
                error=(
                    result.stderr.strip()
                    or f"collection failed with exit code {result.return_code}"
                ),
                limitation=limitation,
            )
        return _result(
            rule,
            ResultStatus.PASS,
            privilege_level,
            evidence=_evidence(rule, result.stdout),
            limitation="collection-only; no compliance assertion",
        )
    status = (
        ResultStatus.PASS
        if _matches(rule, result.stdout.strip(), result.return_code)
        else ResultStatus.FAIL
    )
    if rule.check_type == "ssh_config" and executable_of(result.command) == "sshd":
        limitation = "evaluated against effective sshd configuration"
    return _result(
        rule,
        status,
        privilege_level,
        evidence=_evidence(rule, result.stdout),
        limitation=limitation,
    )
