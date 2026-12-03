import asyncio
import sys
from pathlib import Path
from typing import Annotated

import typer
import yaml
from rich import print

from egida import __version__
from egida.core.exceptions import EgidaError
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
from egida.execution.ssh import DEFAULT_KNOWN_HOSTS
from egida.platform.detection import workstation_info
from egida.platform.discovery import discover
from egida.privileges.sudoers import privileged_commands, render_sudoers
from egida.reporting.html import write_html
from egida.reporting.json import write_json
from egida.reporting.markdown import write_markdown
from egida.rules.loader import load_rules

app = typer.Typer(help="Read-only Linux security auditing.")
system_app = typer.Typer()
audit_app = typer.Typer()
rules_app = typer.Typer()
reports_app = typer.Typer()
app.add_typer(system_app, name="system")
app.add_typer(audit_app, name="audit")
app.add_typer(rules_app, name="rules")
app.add_typer(reports_app, name="reports")

privileges_app = typer.Typer(help="Least-privilege helpers; EGIDA never applies them.")
app.add_typer(privileges_app, name="privileges")

OUTPUT_FORMATS = {"json", "markdown", "html", "text"}

KnownHostsOption = Annotated[
    Path, typer.Option(help="known_hosts file used to verify the host key.")
]
TimeoutOption = Annotated[
    float, typer.Option(min=1, max=300, help="Connection timeout in seconds.")
]
NoAgentOption = Annotated[
    bool, typer.Option("--no-agent", help="Do not use keys from the SSH agent.")
]
NonInteractiveOption = Annotated[
    bool,
    typer.Option("--non-interactive", help="Never prompt for a sudo password (for automation)."),
]


def _project_root() -> Path:
    candidates = [Path.cwd(), Path(__file__).parents[3]]
    for candidate in candidates:
        if (candidate / "data" / "rules").is_dir() and (candidate / "profiles").is_dir():
            return candidate
    raise typer.BadParameter("project data directory was not found")


def load_inventory(path: Path) -> list[InventoryTarget]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if isinstance(raw, list):
        entries: object = raw
    elif isinstance(raw, dict):
        entries = raw.get("targets", [])
    else:
        entries = []
    if not isinstance(entries, list):
        raise typer.BadParameter("inventory targets must be a list")
    targets: list[InventoryTarget] = []
    for item in entries:
        if not isinstance(item, dict):
            raise typer.BadParameter("each inventory target must be a mapping")
        targets.append(InventoryTarget.model_validate(item))
    return targets


@app.command()
def version() -> None:
    print(__version__)


@system_app.command("info")
def system_info() -> None:
    print(workstation_info())


@audit_app.command("local")
def audit_local(
    profile: str = "standard",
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
    profile: str = "standard",
    known_hosts: KnownHostsOption = DEFAULT_KNOWN_HOSTS,
    key: Path | None = None,
    port: int = 22,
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
) -> None:
    audit_target = _ssh_target(target, known_hosts, key, port, timeout)
    audit_target.proxy_jump = proxy_jump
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
    )


@audit_app.command("inventory")
def audit_inventory(
    inventory: Path,
    profile: str = "standard",
    known_hosts: KnownHostsOption = DEFAULT_KNOWN_HOSTS,
    key: Path | None = None,
    output: str = "json",
    report: Path | None = None,
    modules: str | None = None,
    privilege_mode: PrivilegeMode = PrivilegeMode.STANDARD_USER,
    authorize: bool = False,
    timeout: TimeoutOption = 10.0,
    no_agent: NoAgentOption = False,
    non_interactive: NonInteractiveOption = False,
    workers: Annotated[int, typer.Option(min=1, max=32)] = 4,
) -> None:
    """Audit multiple SSH targets listed in a YAML inventory."""
    if not inventory.is_file():
        raise typer.BadParameter("inventory file was not found")
    targets = load_inventory(inventory)
    if not targets:
        raise typer.BadParameter("inventory contains no valid targets")
    if output not in OUTPUT_FORMATS:
        raise typer.BadParameter("output must be json, markdown, html, or text")
    root = _project_root()
    selected = _select_rules(root, profile, modules)

    async def audit_target(item: InventoryTarget) -> AuditReport:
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
        executor = await _open(target, allow_agent=not no_agent)
        try:
            return await run_audit(
                target,
                selected,
                executor,
                privilege_mode=privilege_mode,
                authorize=authorize,
                prompt=authorize and not non_interactive,
            )
        finally:
            await executor.close()

    async def audit_all() -> list[AuditReport | BaseException]:
        semaphore = asyncio.Semaphore(workers)

        async def bounded(item: InventoryTarget) -> AuditReport:
            async with semaphore:
                return await audit_target(item)

        return await asyncio.gather(*(bounded(item) for item in targets), return_exceptions=True)

    reports: list[AuditReport] = []
    errors: dict[str, str] = {}
    for item, outcome in zip(targets, asyncio.run(audit_all()), strict=True):
        if isinstance(outcome, AuditReport):
            reports.append(outcome)
        elif isinstance(outcome, EgidaError | typer.Exit):
            errors[f"{item.user}@{item.host}"] = str(outcome) or "connection failed"
        else:
            raise outcome
    if errors:
        for target_name, message in sorted(errors.items()):
            typer.echo(f"{target_name}: {message}", err=True)
    if report:
        report_payload = "[" + ", ".join(item.model_dump_json() for item in reports) + "]"
        report.write_text(report_payload, encoding="utf-8")
        print(f"Report written to {report}")
    elif output == "json":
        print("[" + ", ".join(item.model_dump_json(indent=2) for item in reports) + "]")
    else:
        for audit_report in reports:
            _print_summary(audit_report)


def _ssh_target(
    target: str, known_hosts: Path, key: Path | None, port: int, timeout: float
) -> AuditTarget:
    if "@" not in target:
        raise typer.BadParameter("target must use USER@HOST syntax")
    user, host = target.split("@", 1)
    return AuditTarget(
        kind=TargetKind.SSH,
        host=host,
        user=user,
        port=port,
        known_hosts=str(known_hosts),
        key_filename=str(key) if key else None,
        timeout=timeout,
    )


async def _open(target: AuditTarget, allow_agent: bool) -> Executor:
    try:
        executor = await connect(target, allow_agent=allow_agent)
    except EgidaError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    if executor.host_key_fingerprint:
        typer.echo(
            f"Verified host key for {target.host}: {executor.host_key_fingerprint}", err=True
        )
    return executor


def _select_rules(root: Path, profile: str, modules: str | None) -> list[AuditRule]:
    rules = load_rules(root / "data" / "rules")
    selected = _rules_for_profile(rules, root / "profiles" / f"{profile}.yaml")
    if modules:
        requested = {item.strip() for item in modules.split(",") if item.strip()}
        selected = [rule for rule in selected if rule.category in requested]
    return selected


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
) -> None:
    if output not in OUTPUT_FORMATS:
        raise typer.BadParameter("output must be json, markdown, html, or text")
    root = _project_root()
    selected = _select_rules(root, profile, modules)

    async def audit() -> AuditReport:
        executor = await _open(target, allow_agent)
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
        print(report.model_dump_json(indent=2))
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
        f"NOT_CHECKED: {counts.get('NOT_CHECKED', 0)}"
    )
    print(
        f"Privilege: {report.privilege_mode} | {report.authorization_status} "
        f"({report.authorization_method})"
    )
    if report.authorization_detail:
        print(f"Authorization: {report.authorization_detail}")
    if report.pending_rules:
        print(f"Privileged checks pending: {len(report.pending_rules)}")


def _rules_for_profile(rules: list[AuditRule], profile_path: Path) -> list[AuditRule]:
    if not profile_path.is_file():
        raise typer.BadParameter(f"unknown profile: {profile_path.stem}")
    import yaml

    configured = yaml.safe_load(profile_path.read_text(encoding="utf-8"))
    ids = set(configured.get("rules", []))
    return [rule for rule in rules if rule.id in ids]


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
    print(rule.model_dump_json(indent=2))


@privileges_app.command("sudoers")
def privileges_sudoers(
    user: Annotated[
        str | None, typer.Option(help="Audit account on the target; defaults to the --ssh user.")
    ] = None,
    profile: str = "standard",
    modules: str | None = None,
    ssh: Annotated[
        str | None,
        typer.Option(help="USER@HOST to read real tool paths from (read-only discovery)."),
    ] = None,
    known_hosts: KnownHostsOption = DEFAULT_KNOWN_HOSTS,
    key: Path | None = None,
    port: int = 22,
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
