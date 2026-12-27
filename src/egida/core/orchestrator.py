"""Application orchestration: connect, discover the target, run rules, assemble the report."""

from collections.abc import Callable
from datetime import UTC, datetime

from egida.core.models import (
    AuditPhase,
    AuditReport,
    AuditRule,
    AuditTarget,
    PrivilegeMode,
    ResultStatus,
    TargetFacts,
    TargetKind,
)
from egida.core.scheduler import AuditScheduler
from egida.execution.base import EnvironmentExecutor, Executor
from egida.execution.local import LocalExecutor
from egida.execution.ssh import SSHExecutor
from egida.platform.discovery import discover
from egida.privileges.manager import PrivilegeManager


async def connect(
    target: AuditTarget,
    *,
    allow_agent: bool = True,
    password: str | None = None,
    passphrase: str | None = None,
) -> Executor:
    """Open the executor for a target; raises EgidaError subclasses on failure.

    ``passphrase`` decrypts ``target.key_filename`` locally; it never reaches the server.
    """
    if target.kind == TargetKind.LOCAL:
        return LocalExecutor()
    return await SSHExecutor.connect(
        host=target.host,
        user=target.user or "",
        port=target.port,
        known_hosts=target.known_hosts,
        key_filename=target.key_filename,
        timeout=target.timeout,
        allow_agent=allow_agent,
        proxy_jump=target.proxy_jump,
        password=password,
        passphrase=passphrase,
    )


async def run_audit(
    target: AuditTarget,
    rules: list[AuditRule],
    executor: Executor,
    *,
    privilege_mode: PrivilegeMode = PrivilegeMode.STANDARD_USER,
    authorize: bool = False,
    prompt: bool = False,
    facts: TargetFacts | None = None,
    password_reader: Callable[[str], str] | None = None,
) -> AuditReport:
    """Audit a connected target; ``facts`` skips discovery when the caller already ran it.

    ``password_reader`` answers the sudo prompt instead of the terminal (``getpass``).
    """
    started = datetime.now(UTC)
    environment = EnvironmentExecutor(executor)
    if facts is None:
        facts = await discover(environment)
    manager = PrivilegeManager(
        privilege_mode,
        executor=environment,
        target_uid=facts.uid,
        target_label=_label(target),
        password_reader=password_reader,
        tools=facts.available_tools,
        target_user=facts.user,
    )
    try:
        scheduled = await AuditScheduler().run(
            rules, environment, manager, authorize=authorize, prompt=prompt, facts=facts
        )
        method = "root" if manager.is_root else manager.method.value
        detail = manager.detail
    finally:
        manager.close()
    results = scheduled.results
    evaluated = sum(result.status != ResultStatus.NOT_CHECKED for result in results)
    errors = list(facts.discovery_errors)
    errors.extend(
        f"{result.rule_id}: {result.error}"
        for result in results
        if result.status == ResultStatus.ERROR and result.error
    )
    return AuditReport(
        started_at=started,
        finished_at=datetime.now(UTC),
        target=target,
        distribution=facts.distribution_name or facts.distribution,
        kernel=facts.kernel,
        target_facts=facts,
        executed_rules=[rule.id for rule in rules],
        results=results,
        execution_errors=errors,
        audit_coverage=(evaluated / len(rules) if rules else 0),
        phase=AuditPhase.FINAL,
        privilege_mode=privilege_mode,
        authorization_status=scheduled.authorization_status.value,
        authorization_method=method,
        authorization_detail=detail,
        pending_rules=scheduled.pending_rule_ids,
    )


def _label(target: AuditTarget) -> str:
    if target.kind == TargetKind.LOCAL:
        return "localhost"
    return f"{target.user}@{target.host}" if target.user else target.host
