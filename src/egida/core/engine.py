"""Rule evaluation: run a whitelisted command, parse its output, compare it.

The engine knows nothing about individual rules. It picks the check variant for the
target, walks its fallback chain, and maps every way a command can go wrong to a status
that never claims more than was verified: only a completed command whose output does
not satisfy ``expect`` is FAIL.
"""

from egida.core.models import (
    AuditResult,
    AuditRule,
    Check,
    PrivilegeLevel,
    ResultStatus,
    TargetFacts,
)
from egida.evidence.sanitizer import sanitize
from egida.execution.base import EXIT_COMMAND_NOT_EXECUTABLE, ExecutionResult, Executor
from egida.rules.expect import ExpectError, compare, select
from egida.rules.parsers import ParseError, parse
from egida.rules.whitelist import canonical, is_allowed, program_of

MAX_EVIDENCE = 4000


def commands_for(rule: AuditRule, facts: TargetFacts | None = None) -> list[str]:
    """Every command a rule may run on this target; used to build sudoers allowlists."""
    variants = [rule.variant_for(facts)] if facts is not None else rule.check
    commands: list[str] = []
    for variant in variants:
        if variant is None:
            continue
        for check in variant.chain():
            command = canonical(check.command)
            if command not in commands:
                commands.append(command)
    return commands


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
        evidence=sanitize(evidence.strip())[:MAX_EVIDENCE],
        error=sanitize(error) if error else None,
        limitation=limitation,
    )


def _unavailable(rule: AuditRule, level: PrivilegeLevel, reason: str) -> AuditResult:
    status = ResultStatus.NOT_APPLICABLE if rule.optional else ResultStatus.ERROR
    return _result(rule, status, level, error=reason)


def _first_stderr_line(result: ExecutionResult, default: str) -> str:
    text = result.stderr.strip()
    return text.splitlines()[0] if text else default


def _evidence(check: Check, selected: object, stdout: str) -> str:
    expect = check.expect
    if expect is not None and expect.key is not None:
        return f"{expect.key} {selected}" if selected is not None else f"{expect.key} is not set"
    if expect is not None and (expect.where is not None or expect.field is not None):
        if isinstance(selected, list):
            items = [
                item if isinstance(item, str) else " ".join(item.values()) for item in selected
            ]
            return "\n".join(items) if items else "(no matching entries)"
    return stdout.strip()


async def evaluate(
    rule: AuditRule,
    executor: Executor,
    privilege_level: PrivilegeLevel = PrivilegeLevel.NONE,
    facts: TargetFacts | None = None,
) -> AuditResult:
    limitation: str | None = None
    if facts is not None:
        supported = facts.matches_distribution(rule.distributions)
        if supported is False:
            return _result(
                rule,
                ResultStatus.NOT_APPLICABLE,
                privilege_level,
                limitation=f"rule does not support {facts.distribution}",
            )
        if supported is None:
            limitation = "target distribution could not be identified"

    variant = rule.variant_for(facts)
    if variant is None:
        return _result(
            rule,
            ResultStatus.NOT_APPLICABLE,
            privilege_level,
            limitation="no check variant for this distribution",
        )

    chain = variant.chain()
    for position, check in enumerate(chain):
        last = position == len(chain) - 1
        if not is_allowed(check.command):
            # The loader rejects these; this guards rules built in code.
            return _result(
                rule,
                ResultStatus.ERROR,
                privilege_level,
                error=f"command is not in the read-only whitelist: {check.command}",
            )
        if (
            facts is not None
            and check.init is not None
            and facts.init_system not in {"unknown", check.init}
        ):
            return _result(
                rule,
                ResultStatus.NOT_APPLICABLE,
                privilege_level,
                limitation=f"requires {check.init}; target uses {facts.init_system}",
            )
        program = program_of(check.command)
        if facts is not None and not facts.has_tool(program):
            if check.if_missing == "not_applicable":
                return _result(
                    rule,
                    ResultStatus.NOT_APPLICABLE,
                    privilege_level,
                    limitation=f"{program} is not installed on the target",
                )
            if check.if_missing == "manual":
                return _missing_manual(rule, check, program, privilege_level)
            if not last:
                continue
            return _unavailable(
                rule, privilege_level, f"required tool not available on target: {program}"
            )

        result = await executor.run(canonical(check.command), timeout=check.timeout)
        if result.timed_out:
            return _result(rule, ResultStatus.ERROR, privilege_level, error="timed out")
        if result.transport_error:
            return _result(rule, ResultStatus.ERROR, privilege_level, error=result.transport_error)
        if result.privilege_denied:
            return _result(
                rule,
                ResultStatus.NOT_CHECKED,
                privilege_level,
                error=_first_stderr_line(result, "sudo refused the command"),
                limitation="sudo did not authorize this command",
            )
        if result.unavailable:
            if check.if_missing == "not_applicable":
                return _result(
                    rule,
                    ResultStatus.NOT_APPLICABLE,
                    privilege_level,
                    limitation=f"{program} is not installed on the target",
                )
            if check.if_missing == "manual":
                return _missing_manual(rule, check, program, privilege_level)
            if not last:
                continue
            return _unavailable(
                rule, privilege_level, _first_stderr_line(result, "command not available")
            )
        if result.return_code is None:
            return _result(
                rule,
                ResultStatus.ERROR,
                privilege_level,
                error=_first_stderr_line(result, "command could not be executed"),
            )
        if result.return_code == EXIT_COMMAND_NOT_EXECUTABLE:
            return _result(
                rule,
                ResultStatus.ERROR,
                privilege_level,
                error="command could not be executed (permission denied)",
            )
        if result.return_code in check.not_applicable_exit_codes:
            return _result(
                rule,
                ResultStatus.NOT_APPLICABLE,
                privilege_level,
                evidence=result.stderr.strip() or result.stdout.strip(),
                limitation=check.note or limitation,
            )
        if result.return_code in check.partial_exit_codes:
            return _result(
                rule,
                ResultStatus.MANUAL,
                privilege_level,
                evidence=result.stdout,
                limitation="incomplete: "
                + _first_stderr_line(result, f"exit code {result.return_code}")
                + "; review what was found and what could not be read",
            )
        if check.parse != "exit_code" and result.return_code not in check.ok_exit_codes:
            if not last:
                continue
            return _result(
                rule,
                ResultStatus.ERROR,
                privilege_level,
                error=_first_stderr_line(
                    result, f"command failed with exit code {result.return_code}"
                ),
            )
        return _judge(rule, check, result, privilege_level, check.note or limitation)

    raise AssertionError("unreachable: the last check always returns")  # pragma: no cover


def _missing_manual(
    rule: AuditRule, check: Check, program: str, level: PrivilegeLevel
) -> AuditResult:
    return _result(
        rule,
        ResultStatus.MANUAL,
        level,
        limitation=(
            f"{program} is not installed on the target"
            + (", nor any earlier alternative" if len(rule_chain(rule, check)) > 1 else "")
            + "; review this control by hand"
        ),
    )


def rule_chain(rule: AuditRule, check: Check) -> list[Check]:
    for variant in rule.check:
        chain = variant.chain()
        if any(item is check for item in chain):
            return chain
    return [check]


def _judge(
    rule: AuditRule,
    check: Check,
    result: ExecutionResult,
    level: PrivilegeLevel,
    limitation: str | None,
) -> AuditResult:
    if check.collect:
        return _result(
            rule,
            ResultStatus.MANUAL,
            level,
            evidence=result.stdout,
            limitation=limitation or "collected for review; no automatic verdict",
        )
    expect = check.expect
    assert expect is not None  # guaranteed by Check validation
    try:
        value = parse(check.parse, result.stdout, result.return_code, check.args)
        selected = select(value, key=expect.key, where=expect.where, field=expect.field)
        if selected is None:
            status = ResultStatus.PASS if expect.missing == "pass" else ResultStatus.FAIL
        else:
            passed = compare(selected, expect.operator, expect.value)
            status = ResultStatus.PASS if passed else ResultStatus.FAIL
    except (ParseError, ExpectError) as exc:
        return _result(rule, ResultStatus.ERROR, level, error=f"rule evaluation failed: {exc}")
    return _result(
        rule,
        status,
        level,
        evidence=_evidence(check, selected, result.stdout),
        limitation=limitation,
    )
