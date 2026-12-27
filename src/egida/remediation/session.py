"""One apply session on a connected host: discover, authorize, audit, plan, apply."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from egida.core.engine import evaluate
from egida.core.exceptions import EgidaError
from egida.core.models import AuditResult, AuditRule, PrivilegeLevel, PrivilegeMode
from egida.execution.base import EnvironmentExecutor, Executor, gather_limited
from egida.platform.discovery import discover
from egida.privileges.manager import AuthorizationMethod, PrivilegeManager
from egida.remediation.engine import Recorder, apply_plan, new_run_id, plan_fixes, undo_run
from egida.remediation.handlers import FixContext
from egida.remediation.lockout import DEFAULT_WATCHDOG_SECONDS, Reconnect
from egida.remediation.models import ApplyRun, PlannedChange


class ApplyError(EgidaError):
    """Apply mode cannot run on this host (no privilege, allowlist only...)."""


@dataclass(frozen=True)
class Login:
    """How the workstation reaches the host, for the anti-lockout flow."""

    reconnect: Reconnect | None = None
    user: str | None = None
    #: "key", "agent" or "password".
    auth: str | None = None
    watchdog_seconds: int = DEFAULT_WATCHDOG_SECONDS


@dataclass
class ApplySession:
    host: str
    rules: list[AuditRule]
    results: list[AuditResult]
    plan: list[PlannedChange]
    run: ApplyRun | None = None


async def authorized_context(
    executor: Executor,
    host: str,
    prompt: bool,
    password_reader: Callable[[str], str] | None,
    login: Login,
) -> tuple[FixContext, PrivilegeManager, PrivilegeLevel]:
    """Discover the host and authorize full sudo once; the caller closes the manager."""
    environment = EnvironmentExecutor(executor)
    facts = await discover(environment)
    manager = PrivilegeManager(
        PrivilegeMode.SUDO_ON_DEMAND,
        executor=environment,
        target_uid=facts.uid,
        target_label=host,
        password_reader=password_reader,
        tools=facts.available_tools,
        target_user=facts.user,
    )
    await manager.authorize(prompt=prompt)
    if not manager.authorized:
        manager.close()
        raise ApplyError(f"apply mode needs root, sudo or doas: {manager.detail or manager.status}")
    if manager.method == AuthorizationMethod.ALLOWLIST:
        manager.close()
        raise ApplyError("the sudoers audit allowlist cannot write; apply mode needs full sudo")
    if manager.method == AuthorizationMethod.DOAS and not await manager.doas_allows_any_command():
        manager.close()
        raise ApplyError(
            "doas allows only some commands here; apply mode needs a rule without 'cmd': "
            f"'permit nopass {facts.user or 'USER'} as root'"
        )
    privileged = manager.privileged_executor(environment)
    level = PrivilegeLevel.ROOT if manager.is_root else PrivilegeLevel.SUDO
    context = FixContext(
        executor=privileged,
        facts=facts,
        run_id=new_run_id(),
        reconnect=login.reconnect,
        login_user=login.user,
        login_auth=login.auth,
        watchdog_seconds=login.watchdog_seconds,
    )
    return context, manager, level


async def remediate(
    executor: Executor,
    rules: list[AuditRule],
    *,
    host: str,
    apply: bool = False,
    prompt: bool = False,
    confirm: Callable[[list[PlannedChange]], bool] | None = None,
    recorder: Recorder | None = None,
    password_reader: Callable[[str], str] | None = None,
    login: Login | None = None,
) -> ApplySession:
    """Audit ``rules``, plan fixes for the failing ones and apply them if asked.

    ``confirm`` sees the plan before anything is written; returning False applies nothing.
    """
    ctx, manager, level = await authorized_context(
        executor, host, prompt, password_reader, login or Login()
    )
    try:
        results = await gather_limited(
            evaluate(rule, ctx.executor, level, ctx.facts) for rule in rules
        )
        plan = await plan_fixes(rules, results, ctx)
        session = ApplySession(host=host, rules=rules, results=results, plan=plan)
        if apply and (confirm is None or confirm(plan)):
            session.run = await apply_plan(
                plan, rules, ctx, host=host, level=level, recorder=recorder
            )
        return session
    finally:
        manager.close()


async def undo(
    executor: Executor,
    run: ApplyRun,
    *,
    prompt: bool = False,
    password_reader: Callable[[str], str] | None = None,
    login: Login | None = None,
) -> ApplyRun:
    login = login or Login()
    if executor.host_key_fingerprint != run.host_key_fingerprint:
        raise ApplyError("this manifest belongs to a host with a different host key")
    if login.reconnect is None and any(change.affects_ssh for change in run.applied):
        raise ApplyError("undoing SSH changes needs the new-connection test")
    ctx, manager, _level = await authorized_context(
        executor, run.host, prompt, password_reader, login
    )
    ctx.run_id = run.run_id
    try:
        undone = await undo_run(run, ctx)
        undone.finished_at = datetime.now(UTC)
        return undone
    finally:
        manager.close()
