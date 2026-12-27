import asyncio
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Annotated

import typer
from rich import print

from egida import __version__
from egida.cli.batch import (
    BatchSummary,
    HostOutcome,
    prepare_report_dir,
    report_names,
    target_label,
)
from egida.cli.hostkeys import hostkeys_app
from egida.cli.keys import key_passphrase
from egida.core.exceptions import EgidaError, RuleValidationError, RunRecordError
from egida.core.inventory import parse_inventory
from egida.core.models import (
    AuditReport,
    AuditRule,
    AuditTarget,
    InventoryTarget,
    PrivilegeMode,
    TargetFacts,
    TargetKind,
)
from egida.core.orchestrator import connect, run_audit
from egida.execution.base import EnvironmentExecutor, Executor
from egida.execution.ssh import DEFAULT_KNOWN_HOSTS, split_host_port
from egida.platform.detection import workstation_info
from egida.platform.discovery import discover
from egida.privileges.sudoers import privileged_commands, render_sudoers
from egida.reporting.html import write_html
from egida.reporting.json import write_json
from egida.reporting.markdown import write_markdown
from egida.rules.catalogue import find_project_root, select_rules
from egida.rules.loader import load_rules

if TYPE_CHECKING:
    from egida.remediation.models import ApplyRun, PlannedChange
    from egida.remediation.session import ApplySession, Login

app = typer.Typer(help="EGIDA: Linux server auditing and hardening over SSH.")
system_app = typer.Typer()
audit_app = typer.Typer()
rules_app = typer.Typer()
reports_app = typer.Typer()
app.add_typer(system_app, name="system")
app.add_typer(audit_app, name="audit")
app.add_typer(rules_app, name="rules")
app.add_typer(reports_app, name="reports")
app.add_typer(hostkeys_app, name="hostkeys")

privileges_app = typer.Typer(help="Least-privilege helpers; EGIDA never applies them.")
app.add_typer(privileges_app, name="privileges")

OUTPUT_FORMATS = {"json", "markdown", "html", "text"}

KnownHostsOption = Annotated[
    Path,
    typer.Option(help="EGIDA's persistent host-key store; use a different file for isolation."),
]
TimeoutOption = Annotated[
    float, typer.Option(min=1, max=300, help="Connection timeout in seconds.")
]
PortOption = Annotated[
    int | None,
    typer.Option(
        min=1, max=65535, help="SSH port: 22 unless USER@HOST:PORT or USER@[IPV6]:PORT gives one."
    ),
]
NoAgentOption = Annotated[
    bool, typer.Option("--no-agent", help="Do not use keys from the SSH agent.")
]
NonInteractiveOption = Annotated[
    bool,
    typer.Option("--non-interactive", help="Never prompt for a sudo password (for automation)."),
]


def _project_root() -> Path:
    try:
        return find_project_root()
    except EgidaError as exc:
        raise typer.BadParameter(str(exc)) from exc


def load_inventory(path: Path) -> list[InventoryTarget]:
    try:
        return parse_inventory(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc


@app.command()
def version() -> None:
    print(__version__)


@app.command()
def tui() -> None:
    """Open EGIDA's interactive terminal interface."""
    from egida.tui.app import EgidaApp

    EgidaApp(root=_project_root()).run()


@system_app.command("info")
def system_info() -> None:
    print(workstation_info())


@audit_app.command("local")
def audit_local(
    profile: str = "recommended",
    modules: str | None = None,
    output: str = "json",
    report: Path | None = None,
    privilege_mode: PrivilegeMode = PrivilegeMode.STANDARD_USER,
    authorize: bool = False,
    non_interactive: NonInteractiveOption = False,
) -> None:
    _run_audit(
        AuditTarget(kind=TargetKind.LOCAL),
        profile,
        modules,
        output,
        report,
        privilege_mode,
        authorize,
        prompt=authorize and not non_interactive,
    )


@audit_app.command("ssh")
def audit_ssh(
    target: str,
    profile: str = "recommended",
    known_hosts: KnownHostsOption = DEFAULT_KNOWN_HOSTS,
    key: Path | None = None,
    port: PortOption = None,
    output: str = "json",
    report: Path | None = None,
    modules: str | None = None,
    privilege_mode: PrivilegeMode = PrivilegeMode.STANDARD_USER,
    authorize: bool = False,
    timeout: TimeoutOption = 10.0,
    no_agent: NoAgentOption = False,
    non_interactive: NonInteractiveOption = False,
    proxy_jump: Annotated[
        str | None,
        typer.Option(help="USER@HOST[:PORT] jump host; both host keys must be in known_hosts."),
    ] = None,
    password_stdin: Annotated[
        bool,
        typer.Option("--password-stdin", hidden=True),
    ] = False,
) -> None:
    ssh_password = _read_password_stdin() if password_stdin else None
    audit_target = _ssh_target(target, known_hosts, key, port, timeout)
    audit_target.proxy_jump = proxy_jump
    passphrase = key_passphrase(key, non_interactive=non_interactive)
    _run_audit(
        audit_target,
        profile,
        modules,
        output,
        report,
        privilege_mode,
        authorize,
        allow_agent=not no_agent,
        prompt=authorize and not non_interactive,
        ssh_password=ssh_password,
        passphrase=passphrase,
    )


@audit_app.command("inventory")
def audit_inventory(
    inventory: Path,
    profile: str = "recommended",
    known_hosts: KnownHostsOption = DEFAULT_KNOWN_HOSTS,
    key: Path | None = None,
    output: str = "json",
    report: Annotated[
        Path | None,
        typer.Option(help="Directory for one report per host (--output format) and index.json."),
    ] = None,
    modules: str | None = None,
    privilege_mode: PrivilegeMode = PrivilegeMode.STANDARD_USER,
    authorize: bool = False,
    timeout: TimeoutOption = 10.0,
    no_agent: NoAgentOption = False,
    non_interactive: NonInteractiveOption = False,
    workers: Annotated[int, typer.Option(min=1, max=32)] = 4,
) -> None:
    """Audit multiple SSH targets listed in a YAML inventory.

    With --report DIR, each host gets a report in the --output format plus an
    index.json summary. Exit code: 2 if a host was unreachable or a check ended
    ERROR, 1 if a control failed, 0 otherwise.
    """
    if not inventory.is_file():
        raise typer.BadParameter("inventory file was not found")
    targets = load_inventory(inventory)
    if not targets:
        raise typer.BadParameter("inventory contains no valid targets")
    if output not in OUTPUT_FORMATS:
        raise typer.BadParameter("output must be json, markdown, html, or text")
    if report and output == "text":
        raise typer.BadParameter("text output cannot be written to report files")
    root = _project_root()
    selected = _select_rules(root, profile, modules)
    prompt = authorize and not non_interactive
    if prompt and workers > 1:
        # Each host asks for its own sudo password; one host at a time keeps the
        # prompts apart and never sends one host's password to another.
        typer.echo("sudo prompts enabled: auditing one host at a time", err=True)
        workers = 1

    passphrase = key_passphrase(key, non_interactive=non_interactive)

    async def audit_target(item: InventoryTarget) -> HostOutcome:
        target = AuditTarget(
            kind=TargetKind.SSH,
            host=item.host,
            user=item.user,
            port=item.port,
            known_hosts=str(known_hosts),
            key_filename=str(key) if key else None,
            timeout=timeout,
            proxy_jump=item.proxy_jump,
        )
        try:
            executor = await connect(target, allow_agent=not no_agent, passphrase=passphrase)
        except EgidaError as exc:
            return HostOutcome(item, error=str(exc) or "connection failed")
        if executor.host_key_fingerprint:
            typer.echo(
                f"Verified host key for {target_label(item)}: {executor.host_key_fingerprint}",
                err=True,
            )
        try:
            audited = await run_audit(
                target,
                selected,
                executor,
                privilege_mode=privilege_mode,
                authorize=authorize,
                prompt=prompt,
            )
        except EgidaError as exc:
            return HostOutcome(item, error=str(exc) or "audit failed")
        finally:
            await executor.close()
        return HostOutcome(item, report=audited)

    async def audit_all() -> list[HostOutcome]:
        semaphore = asyncio.Semaphore(workers)

        async def bounded(item: InventoryTarget) -> HostOutcome:
            async with semaphore:
                return await audit_target(item)

        return await asyncio.gather(*(bounded(item) for item in targets))

    summary = BatchSummary(asyncio.run(audit_all()), selected)
    for outcome in summary.outcomes:
        if outcome.report is None:
            typer.echo(f"{outcome.label}: {outcome.error}", err=True)
    if report:
        try:
            prepare_report_dir(report)
        except ValueError as exc:
            raise typer.BadParameter(str(exc)) from exc
        names = report_names(targets, output)
        for outcome, name in zip(summary.outcomes, names, strict=True):
            if outcome.report is None:
                continue
            destination = report / name
            if output == "json":
                write_json(outcome.report, destination)
            elif output == "markdown":
                write_markdown(outcome.report, destination)
            else:
                write_html(outcome.report, destination, root / "templates" / "reports")
            outcome.report_file = name
        (report / "index.json").write_text(
            json.dumps(summary.index(profile), indent=2) + "\n", encoding="utf-8"
        )
        typer.echo(f"Reports written to {report}")
        typer.echo("\n".join(summary.table()))
    elif output == "json":
        reports = [outcome.report for outcome in summary.outcomes if outcome.report]
        # typer.echo, not Rich: Rich wraps long lines and reads [brackets] as markup.
        typer.echo("[" + ", ".join(item.model_dump_json(indent=2) for item in reports) + "]")
        typer.echo("\n".join(summary.table()), err=True)
    else:
        for outcome in summary.outcomes:
            if outcome.report is not None:
                _print_summary(outcome.report)
                typer.echo("")
        typer.echo("\n".join(summary.table()))
    if summary.exit_code:
        raise typer.Exit(code=summary.exit_code)


def _ssh_target(
    target: str, known_hosts: Path, key: Path | None, port: int | None, timeout: float
) -> AuditTarget:
    user, host, target_port = _user_host_port(target)
    if port is not None and target_port is not None and port != target_port:
        raise typer.BadParameter(
            f"the target names port {target_port} but --port is {port}; give only one"
        )
    return AuditTarget(
        kind=TargetKind.SSH,
        host=host,
        user=user,
        port=port or target_port or 22,
        known_hosts=str(known_hosts),
        key_filename=str(key) if key else None,
        timeout=timeout,
    )


def _user_host_port(target: str) -> tuple[str, str, int | None]:
    """``USER@HOST``, ``USER@HOST:PORT``, ``USER@[IPV6]:PORT``; a bare IPv6 has no port."""
    user, at, host_port = target.rpartition("@")
    if not at or not user or not host_port:
        raise typer.BadParameter("target must use USER@HOST[:PORT] syntax")
    try:
        host, port = split_host_port(host_port)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from None
    return user, host, port


async def _open(
    target: AuditTarget,
    allow_agent: bool,
    *,
    password: str | None = None,
    passphrase: str | None = None,
) -> Executor:
    try:
        executor = await connect(
            target, allow_agent=allow_agent, password=password, passphrase=passphrase
        )
    except EgidaError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    if executor.host_key_fingerprint:
        typer.echo(
            f"Verified host key for {target.host}: {executor.host_key_fingerprint}", err=True
        )
    return executor


def _read_password_stdin() -> str:
    password = sys.stdin.readline()
    if not password:
        raise typer.BadParameter("--password-stdin requires a password on stdin")
    password = password.rstrip("\r\n")
    if not password:
        raise typer.BadParameter("--password-stdin requires a non-empty password")
    return password


def _select_rules(root: Path, profile: str, modules: str | None) -> list[AuditRule]:
    try:
        return select_rules(root, profile, modules)
    except RuleValidationError as exc:
        raise typer.BadParameter(str(exc)) from exc


def _run_audit(
    target: AuditTarget,
    profile: str,
    modules: str | None,
    output: str,
    report_path: Path | None,
    privilege_mode: PrivilegeMode,
    authorize: bool,
    *,
    allow_agent: bool = True,
    prompt: bool = False,
    ssh_password: str | None = None,
    passphrase: str | None = None,
) -> None:
    if output not in OUTPUT_FORMATS:
        raise typer.BadParameter("output must be json, markdown, html, or text")
    root = _project_root()
    selected = _select_rules(root, profile, modules)

    async def audit() -> AuditReport:
        executor = await _open(target, allow_agent, password=ssh_password, passphrase=passphrase)
        try:
            return await run_audit(
                target,
                selected,
                executor,
                privilege_mode=privilege_mode,
                authorize=authorize,
                prompt=prompt,
            )
        finally:
            await executor.close()

    report = asyncio.run(audit())
    results = report.results
    if report_path:
        if output == "json":
            write_json(report, report_path)
        elif output == "markdown":
            write_markdown(report, report_path)
        elif output == "html":
            write_html(report, report_path, root / "templates" / "reports")
        else:
            raise typer.BadParameter("text output cannot be written to a report file")
        print(f"Report written to {report_path}")
    elif output == "json":
        typer.echo(report.model_dump_json(indent=2))
    else:
        _print_summary(report)
        for result in results:
            detail = (
                f" ({result.error or result.limitation})"
                if (result.error or result.limitation)
                else ""
            )
            print(f"{result.status}: {result.rule_id}{detail}")
    if any(result.status.value == "ERROR" for result in results):
        raise typer.Exit(code=2)
    if any(result.status.value == "FAIL" for result in results):
        raise typer.Exit(code=1)


def _print_summary(report: AuditReport) -> None:
    counts: dict[str, int] = {}
    for result in report.results:
        counts[result.status.value] = counts.get(result.status.value, 0) + 1
    facts = report.target_facts
    print(f"Target: {report.target.host}")
    if facts is not None:
        print(
            f"System: {report.distribution or 'unknown'} | kernel {facts.kernel or 'unknown'}"
            f" | user {facts.user or 'unknown'} (uid {facts.uid})"
        )
        for problem in facts.discovery_errors:
            print(f"Discovery: {problem}")
    print(
        f"Checks: {len(report.results)} | PASS: {counts.get('PASS', 0)} | "
        f"FAIL: {counts.get('FAIL', 0)} | WARNING: {counts.get('WARNING', 0)} | "
        f"ERROR: {counts.get('ERROR', 0)} | "
        f"NOT_APPLICABLE: {counts.get('NOT_APPLICABLE', 0)} | "
        f"NOT_CHECKED: {counts.get('NOT_CHECKED', 0)} | "
        f"MANUAL: {counts.get('MANUAL', 0)}"
    )
    print(
        f"Privilege: {report.privilege_mode} | {report.authorization_status} "
        f"({report.authorization_method})"
    )
    if report.authorization_detail:
        print(f"Authorization: {report.authorization_detail}")
    if report.pending_rules:
        print(f"Privileged checks pending: {len(report.pending_rules)}")


@rules_app.command("list")
def rules_list() -> None:
    root = _project_root()
    for rule in load_rules(root / "data" / "rules"):
        print(f"{rule.id}: {rule.title}")


@rules_app.command("show")
def rules_show(rule_id: str) -> None:
    root = _project_root()
    rule = next((item for item in load_rules(root / "data" / "rules") if item.id == rule_id), None)
    if rule is None:
        raise typer.BadParameter(f"unknown rule: {rule_id}")
    typer.echo(rule.model_dump_json(indent=2))


@privileges_app.command("sudoers")
def privileges_sudoers(
    user: Annotated[
        str | None, typer.Option(help="Audit account on the target; defaults to the --ssh user.")
    ] = None,
    profile: str = "recommended",
    modules: str | None = None,
    ssh: Annotated[
        str | None,
        typer.Option(help="USER@HOST to read real tool paths from (read-only discovery)."),
    ] = None,
    known_hosts: KnownHostsOption = DEFAULT_KNOWN_HOSTS,
    key: Path | None = None,
    port: PortOption = None,
    timeout: TimeoutOption = 10.0,
    no_agent: NoAgentOption = False,
    proxy_jump: Annotated[
        str | None, typer.Option(help="USER@HOST[:PORT] jump host for --ssh discovery.")
    ] = None,
    output: Annotated[
        Path | None, typer.Option(help="Write the allowlist to this file instead of stdout.")
    ] = None,
) -> None:
    """Print a sudoers allowlist with the exact privileged commands of a profile."""
    root = _project_root()
    selected = _select_rules(root, profile, modules)
    facts: TargetFacts | None = None
    source = "Debian/Ubuntu defaults; verify with 'command -v' on the target"
    if ssh:
        target = _ssh_target(ssh, known_hosts, key, port, timeout)
        target.proxy_jump = proxy_jump

        async def discover_target() -> TargetFacts:
            executor = await _open(target, not no_agent)
            try:
                return await discover(EnvironmentExecutor(executor))
            finally:
                await executor.close()

        facts = asyncio.run(discover_target())
        user = user or target.user
        source = f"discovered on {target.host}"
    if not user:
        raise typer.BadParameter("--user is required unless --ssh is given")
    try:
        text = render_sudoers(
            user,
            privileged_commands(selected, facts),
            facts.tool_paths if facts else None,
            source=source,
        )
    except ValueError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    # sudoers rejects CRLF, so never let Windows translate line endings.
    if output:
        output.write_text(text, encoding="utf-8", newline="\n")
        typer.echo(f"Sudoers allowlist written to {output}", err=True)
    else:
        sys.stdout.flush()
        sys.stdout.buffer.write(text.encode("utf-8"))
        sys.stdout.buffer.flush()


@reports_app.command("list")
def reports_list() -> None:
    print("Reports are stored on the administrator workstation.")


apply_app = typer.Typer(
    help="Plan and apply hardening fixes. Changes the target: backups, verification, undo."
)
app.add_typer(apply_app, name="apply")

DEFAULT_RUNS_DIR = DEFAULT_KNOWN_HOSTS.parent / "runs"
RollbackOption = Annotated[
    int,
    typer.Option(
        min=30,
        max=900,
        help="Anti-lockout: seconds before the server restores sshd_config unless confirmed.",
    ),
]
RunsDirOption = Annotated[
    Path, typer.Option(help="Where manifest.json, CHANGES.md, rollback.sh and backups go.")
]


def _apply_rules(root: Path, rule_ids: str | None, profile: str | None) -> list[AuditRule]:
    if bool(rule_ids) == bool(profile):
        raise typer.BadParameter("select the fixes with exactly one of --rules or --profile")
    if profile:
        return _select_rules(root, profile, None)
    catalogue = {rule.id: rule for rule in _select_rules(root, "strict", None)}
    wanted = [item.strip() for item in (rule_ids or "").split(",") if item.strip()]
    unknown = [item for item in wanted if item not in catalogue]
    if unknown:
        raise typer.BadParameter(f"unknown rules: {', '.join(unknown)}")
    return [catalogue[item] for item in wanted]


def print_plan(plan: "list[PlannedChange]") -> None:
    """Plain text on purpose: diffs come from the server and are never parsed as markup."""
    if not plan:
        typer.echo("Nothing to fix: no selected rule fails.")
        return
    for change in plan:
        typer.echo(f"{change.index:>2}. [{change.status.value}] {change.rule_id}  {change.target}")
        for text in (change.reason, *change.warnings):
            if text:
                typer.echo(f"      {text}")
        for line in change.diff.splitlines():
            typer.echo(f"      {line}")


@apply_app.command("ssh")
def apply_ssh(
    target: str,
    rules: Annotated[str | None, typer.Option(help="Comma-separated rule IDs to fix.")] = None,
    profile: Annotated[
        str | None, typer.Option(help="Fix every failing rule of a profile.")
    ] = None,
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Show the plan only.")] = False,
    yes: Annotated[bool, typer.Option("--yes", help="Apply without asking (automation).")] = False,
    runs_dir: RunsDirOption = DEFAULT_RUNS_DIR,
    known_hosts: KnownHostsOption = DEFAULT_KNOWN_HOSTS,
    key: Path | None = None,
    port: PortOption = None,
    timeout: TimeoutOption = 10.0,
    no_agent: NoAgentOption = False,
    non_interactive: NonInteractiveOption = False,
    proxy_jump: Annotated[str | None, typer.Option(help="USER@HOST[:PORT] jump host.")] = None,
    rollback_seconds: RollbackOption = 120,
) -> None:
    """Fix failing rules on USER@HOST: plan, confirm, back up, apply, verify, record.

    SSH changes go through the anti-lockout flow: sshd -t, a server-side rollback watchdog,
    a reload and a brand-new SSH connection before they are confirmed.
    """
    from egida.remediation.artifacts import RunRecorder, check_record_dir, run_directory
    from egida.remediation.models import ChangeStatus
    from egida.remediation.session import ApplyError, remediate

    selected = _apply_rules(_project_root(), rules, profile)
    audit_target = _ssh_target(target, known_hosts, key, port, timeout)
    audit_target.proxy_jump = proxy_jump
    passphrase = key_passphrase(key, non_interactive=non_interactive)
    login = _login(audit_target, not no_agent, rollback_seconds, passphrase)
    recorders: list[RunRecorder] = []

    def confirm(plan: "list[PlannedChange]") -> bool:
        print_plan(plan)
        ready = sum(change.status == ChangeStatus.READY for change in plan)
        if dry_run or not ready:
            return False
        if not yes:
            if non_interactive:
                typer.echo("Not applied: --non-interactive needs --yes to apply.")
                return False
            if not typer.confirm(f"Apply {ready} change(s) to {audit_target.host}?"):
                return False
        return True

    async def session() -> "ApplySession":
        executor = await _open(audit_target, not no_agent, passphrase=passphrase)
        try:

            def record(run: "ApplyRun", files: dict[str, str]) -> None:
                if not recorders:
                    recorders.append(RunRecorder(run_directory(runs_dir, run.host, run.run_id)))
                recorders[0].record(run, files)

            return await remediate(
                executor,
                selected,
                host=audit_target.host,
                apply=True,
                prompt=not non_interactive,
                confirm=confirm,
                recorder=record,
                login=login,
            )
        finally:
            await executor.close()

    def show(run: "ApplyRun") -> bool:
        """Print every change that did something; True when an undo failed."""
        for change in run.changes:
            if change.status not in {ChangeStatus.READY, ChangeStatus.NOOP}:
                detail = f" ({change.error})" if change.error else ""
                typer.echo(f"{change.index:>2}. {change.status.value}: {change.rule_id}{detail}")
        return any(change.status == ChangeStatus.UNDO_FAILED for change in run.changes)

    try:
        if not dry_run:
            # Before connecting: an apply that cannot record its run must not start.
            check_record_dir(run_directory(runs_dir, audit_target.host, "x").parent)
        result = asyncio.run(session())
    except RunRecordError as exc:
        # The record failed partway: still say what each change did to the server.
        undo_failed = exc.run is not None and show(exc.run)
        typer.echo(f"error: {exc}", err=True)
        if undo_failed:
            typer.echo("error: an undo failed; check the host", err=True)
        raise typer.Exit(code=3 if undo_failed else 2) from exc
    except ApplyError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    if result.run is None:
        return
    undo_failed = show(result.run)
    if recorders:
        typer.echo(f"Run recorded in {recorders[0].directory}")
    if undo_failed:
        typer.echo("error: an undo failed; check the host and rollback.sh", err=True)
        raise typer.Exit(code=3)


@apply_app.command("undo")
def apply_undo(
    target: str,
    manifest: Annotated[Path, typer.Argument(help="manifest.json of the run to undo.")],
    yes: Annotated[bool, typer.Option("--yes", help="Undo without asking.")] = False,
    known_hosts: KnownHostsOption = DEFAULT_KNOWN_HOSTS,
    key: Path | None = None,
    port: PortOption = None,
    timeout: TimeoutOption = 10.0,
    no_agent: NoAgentOption = False,
    non_interactive: NonInteractiveOption = False,
    rollback_seconds: RollbackOption = 120,
) -> None:
    """Undo the applied changes of an earlier run, newest first (SSH changes guarded)."""
    from egida.remediation.artifacts import RunRecorder, check_record_dir, load_manifest
    from egida.remediation.models import ChangeStatus
    from egida.remediation.session import ApplyError, undo

    try:
        run = load_manifest(manifest)
    except (OSError, ValueError) as exc:
        raise typer.BadParameter(f"cannot read manifest: {exc}") from exc
    if not run.applied:
        typer.echo("Nothing to undo in this run.")
        return
    for change in reversed(run.applied):
        typer.echo(f"{change.index:>2}. {change.rule_id}  {change.target}")
    if not yes and (non_interactive or not typer.confirm(f"Undo {len(run.applied)} change(s)?")):
        typer.echo("Nothing undone.")
        return
    audit_target = _ssh_target(target, known_hosts, key, port, timeout)
    passphrase = key_passphrase(key, non_interactive=non_interactive)

    async def session() -> "ApplyRun":
        executor = await _open(audit_target, not no_agent, passphrase=passphrase)
        try:
            return await undo(
                executor,
                run,
                prompt=not non_interactive,
                login=_login(audit_target, not no_agent, rollback_seconds, passphrase),
            )
        finally:
            await executor.close()

    acted = {change.index for change in run.applied}
    try:
        # The record must be updatable, or it would no longer match the server.
        check_record_dir(manifest.parent)
        undone = asyncio.run(session())
    except (ApplyError, RunRecordError, ValueError) as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    record_error: RunRecordError | None = None
    try:
        RunRecorder(manifest.parent).record_undo(undone, acted)
    except RunRecordError as exc:
        record_error = exc
    failed = [change for change in undone.changes if change.status == ChangeStatus.UNDO_FAILED]
    for change in failed:
        typer.echo(f"undo failed: {change.rule_id}: {change.error}", err=True)
    if record_error is not None:
        typer.echo(f"error: {record_error}", err=True)
    if failed or record_error is not None:
        raise typer.Exit(code=3 if failed else 2)
    typer.echo("Every applied change was undone.")


def _login(
    target: AuditTarget, allow_agent: bool, rollback_seconds: int, passphrase: str | None = None
) -> "Login":
    """New-connection test for the anti-lockout flow: same target, same credentials."""
    from egida.remediation.session import Login

    async def reconnect() -> str | None:
        try:
            probe = await connect(target, allow_agent=allow_agent, passphrase=passphrase)
        except Exception as exc:  # any failure to log in again means "would lock out"
            return str(exc) or type(exc).__name__
        try:
            result = await probe.run("id -u", timeout=target.timeout)
            if result.return_code != 0:
                return result.transport_error or f"id -u exited with {result.return_code}"
            return None
        finally:
            await probe.close()

    return Login(
        reconnect=reconnect,
        user=target.user,
        auth="key" if target.key_filename else "agent" if allow_agent else "key",
        watchdog_seconds=rollback_seconds,
    )
