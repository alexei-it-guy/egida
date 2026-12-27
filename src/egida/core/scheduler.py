from pydantic import BaseModel, Field

from egida.core.engine import evaluate
from egida.core.models import AuditResult, AuditRule, PrivilegeLevel, ResultStatus, TargetFacts
from egida.execution.base import MAX_PARALLEL_COMMANDS, Executor, gather_limited
from egida.privileges.manager import AuthorizationStatus, PrivilegeManager

#: Commands run at once on one target; keeps the audit light on small servers.
DEFAULT_CONCURRENCY = MAX_PARALLEL_COMMANDS


class SchedulerResult(BaseModel):
    results: list[AuditResult] = Field(default_factory=list)
    pending_rule_ids: list[str] = Field(default_factory=list)
    authorization_status: AuthorizationStatus = AuthorizationStatus.NOT_REQUESTED


class AuditScheduler:
    """Run rules once, first without privilege and optionally with sudo.

    Rules of one phase run concurrently, bounded by ``concurrency``; results keep the
    order of the rule list so reports are stable.
    """

    def __init__(self, concurrency: int = DEFAULT_CONCURRENCY) -> None:
        self.concurrency = max(1, concurrency)

    async def run(
        self,
        rules: list[AuditRule],
        executor: Executor,
        manager: PrivilegeManager,
        *,
        authorize: bool = False,
        prompt: bool = False,
        facts: TargetFacts | None = None,
    ) -> SchedulerResult:
        immediate = [
            rule
            for rule in rules
            if rule.required_privilege in {PrivilegeLevel.NONE, PrivilegeLevel.USER}
        ]
        privileged = [
            rule
            for rule in rules
            if rule.required_privilege in {PrivilegeLevel.SUDO, PrivilegeLevel.ROOT}
        ]
        results = await self._evaluate_all(
            immediate, executor, manager.effective_level, facts, "trusted-handler"
        )
        if not privileged:
            return SchedulerResult(results=results, authorization_status=manager.status)
        # Privilege is only requested after every unprivileged rule has run.
        if authorize:
            await manager.authorize(prompt=prompt)
        if manager.authorized:
            level = PrivilegeLevel.ROOT if manager.is_root else PrivilegeLevel.SUDO
            method = "root" if manager.is_root else manager.method.value
            privileged_executor = manager.privileged_executor(executor)
            elevated = await self._evaluate_all(
                privileged, privileged_executor, level, facts, method
            )
            results.extend(elevated)
            return SchedulerResult(
                results=results,
                authorization_status=manager.status,
                pending_rule_ids=[
                    result.rule_id
                    for result in elevated
                    if result.status == ResultStatus.NOT_CHECKED
                ],
            )
        results.extend(
            AuditResult(
                rule_id=rule.id,
                status=ResultStatus.NOT_CHECKED,
                error="privileged authorization was not granted",
                limitation=manager.detail
                or "requires sudo, doas or restricted administrator authorization",
                privilege_level=rule.required_privilege,
                source="ssh" if executor.remote else "local",
                execution_method="not-executed",
            )
            for rule in privileged
        )
        return SchedulerResult(
            results=results,
            pending_rule_ids=[rule.id for rule in privileged],
            authorization_status=manager.status,
        )

    async def _evaluate_all(
        self,
        rules: list[AuditRule],
        executor: Executor,
        level: PrivilegeLevel,
        facts: TargetFacts | None,
        method: str,
    ) -> list[AuditResult]:
        async def one(rule: AuditRule) -> AuditResult:
            result = await evaluate(rule, executor, level, facts)
            return self._annotate(result, executor, method)

        return await gather_limited((one(rule) for rule in rules), self.concurrency)

    @staticmethod
    def _annotate(result: AuditResult, executor: Executor, method: str) -> AuditResult:
        return result.model_copy(
            update={
                "source": "ssh" if executor.remote else "local",
                "execution_method": method,
            }
        )
