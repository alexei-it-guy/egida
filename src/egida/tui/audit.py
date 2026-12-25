"""Audit screen: score, categories, rule results, live console and rule details."""

from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, cast

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import Screen
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    RichLog,
    Static,
    TabbedContent,
    TabPane,
    Tree,
)

from egida.core.exceptions import EgidaError, RunRecordError
from egida.core.models import AuditResult, AuditRule, ResultStatus
from egida.execution.base import ExecutionResult
from egida.remediation.artifacts import load_manifest
from egida.remediation.models import ApplyRun, ChangeStatus, PlannedChange
from egida.rules.catalogue import profile_names
from egida.tui.dialogs import (
    ApplyAuthDialog,
    ApplyResultDialog,
    ExportDialog,
    PlanDialog,
    ProfileDialog,
    RunsDialog,
    SudoersDialog,
    plan_text,
)
from egida.tui.session import (
    AUTH_LABEL,
    ApplyCredentials,
    AuditSession,
    RecordedRun,
    recent_from_session,
)
from egida.tui.theme import (
    BLUE,
    GOLD,
    GREEN_T,
    MUTED,
    ORANGE,
    PRIVILEGE_LABEL,
    RED,
    SEVERITY_STYLE,
    brand,
    category_label,
    counted,
    severity_text,
    status_text,
)

if TYPE_CHECKING:
    from egida.tui.app import EgidaApp

STEPS = ("Conexión", "Exploración", "Auditoría", "Fixes", "Aplicar", "Informe")

FILTERS: tuple[tuple[str, frozenset[ResultStatus] | None], ...] = (
    ("todas", None),
    ("fallan", frozenset({ResultStatus.FAIL})),
    ("manuales", frozenset({ResultStatus.MANUAL})),
    (
        "incidencias",
        frozenset({ResultStatus.ERROR, ResultStatus.NOT_CHECKED, ResultStatus.WARNING}),
    ),
    ("pasan", frozenset({ResultStatus.PASS})),
)

AUTHORIZATION_LABEL = {
    "not-requested": "sin elevación",
    "denied": "sudo denegado",
    "unavailable": "sudo no disponible",
    "cancelled": "sudo cancelado",
    "available": "sudo disponible",
}
METHOD_LABEL = {
    "root": "root",
    "sudo-noninteractive": "sudo",
    "sudo-password": "sudo",
    "sudoers-allowlist": "allowlist sudoers",
}


def command_line(command: str, result: ExecutionResult, now: datetime | None = None) -> Text:
    """One console line: time, command and outcome; output and stdin are never shown."""
    if result.timed_out:
        outcome = ("tiempo agotado", ORANGE)
    elif result.transport_error:
        outcome = ("error de transporte", RED)
    elif result.privilege_denied:
        outcome = ("sudo denegado", ORANGE)
    elif result.unavailable:
        outcome = ("no disponible", "dim")
    elif result.return_code == 0:
        outcome = ("✔", GREEN_T)
    else:
        outcome = (f"exit {result.return_code}", GOLD)
    return Text.assemble(
        ((now or datetime.now()).strftime("%H:%M:%S"), "dim"),
        " ",
        ("$", GREEN_T),
        " ",
        command,
        "  ",
        outcome,
    )


def info_line(message: str, style: str = "", now: datetime | None = None) -> Text:
    return Text.assemble(
        ((now or datetime.now()).strftime("%H:%M:%S"), "dim"),
        " ",
        ("i", f"bold {GOLD}"),
        " ",
        (message, style),
    )


def rule_detail(rule: AuditRule, result: AuditResult | None) -> Text:
    """Detail panel text; server-provided strings are plain text, never markup."""
    text = Text()
    text.append(rule.id, style=f"bold {GOLD}")
    text.append("  ")
    text.append(rule.title, style="bold")
    text.append("\n")
    text.append_text(severity_text(rule.severity))
    text.append("   ")
    text.append_text(status_text(result.status if result else None))
    level = result.privilege_level if result else rule.required_privilege
    text.append(f"   privilegio {PRIVILEGE_LABEL[level]}", style="dim")
    text.append("\n\nPor qué\n", style="bold")
    text.append(rule.description or "—", style="#c9cbd1")
    text.append("\n\nEvidencia\n", style="bold")
    if result is None:
        text.append("Pendiente de auditar.", style="dim")
    else:
        text.append(result.evidence or "—", style=MUTED)
        if result.limitation:
            text.append(f"\nLimitación: {result.limitation}", style=GOLD)
        if result.error:
            text.append(f"\nError: {result.error}", style=ORANGE)
        text.append(f"\norigen {result.source} · método {result.execution_method}", style="dim")
    text.append("\n\nRemediación\n", style="bold")
    text.append(rule.remediation or "—")
    text.append("\n\nSeguridad del acceso\n", style="bold")
    if rule.flags.get("affects_ssh"):
        text.append(
            "⚠ Afecta al acceso SSH: al aplicarlo pasará siempre por el flujo anti-bloqueo "
            "(temporizador de rollback y prueba de nueva conexión).",
            style=ORANGE,
        )
        if rule.preconditions:
            text.append(f"\nPrecondiciones: {', '.join(rule.preconditions)}", style="dim")
    else:
        text.append("✔ No afecta al acceso SSH.", style=GREEN_T)
    if rule.references:
        text.append("\n\nReferencias\n", style="bold")
        text.append("\n".join(rule.references), style="dim")
    return text


class AuditScreen(Screen[None]):
    BINDINGS = [
        Binding("space", "toggle_mark", "Marcar"),
        Binding("p", "profile", "Perfil"),
        Binding("f", "filter", "Filtrar"),
        Binding("a", "plan", "Plan de fixes"),
        Binding("d", "simulate", "Simular"),
        Binding("u", "undo", "Deshacer"),
        Binding("e", "export", "Exportar informe"),
        Binding("s", "sudoers", "Allowlist sudoers"),
        Binding("r", "reaudit", "Re-auditar"),
        Binding("b", "backups", "Backups"),
        Binding("n", "new_connection", "Nueva conexión"),
        Binding("q", "app.quit", "Salir"),
    ]
    CSS = """
    .serverbar {
        height: 3;
        background: #1b1c21;
        border-bottom: solid #2c2d33;
        padding: 0 1;
        text-wrap: nowrap;
        text-overflow: ellipsis;
    }
    #body { height: 1fr; }
    #left { width: 24%; min-width: 22; }
    #score { height: 9; padding: 0 1; }
    #cats { height: 1fr; }
    #center { width: 1fr; min-width: 30; }
    #rules { height: 3fr; }
    #bottom { height: 2fr; }
    #right { width: 32%; min-width: 28; padding: 0 1; }
    #actions { height: 1; background: #26272d; padding: 0 1; }
    #selinfo { width: 1fr; height: 1; }
    #plan-btn { width: 22; }
    #profile-btn { width: auto; }
    """

    def __init__(self, session: AuditSession) -> None:
        super().__init__()
        self.session = session
        self.step = "Conexión"
        self.exported = False
        self.busy = False
        self.category: str | None = None
        self.filter_index = 0
        self.selected: set[str] = set()

    @property
    def egida(self) -> "EgidaApp":
        return cast("EgidaApp", self.app)

    def compose(self) -> ComposeResult:
        yield brand()
        yield Static(id="serverbar", classes="serverbar")
        with Horizontal(id="body"):
            with Vertical(id="left"):
                yield Static(id="score", classes="panel")
                yield Tree(Text("Todas"), id="cats", classes="panel")
            with Vertical(id="center"):
                yield DataTable(id="rules", classes="panel", cursor_type="row", zebra_stripes=True)
                with TabbedContent(id="bottom", classes="panel"):
                    with TabPane("Consola", id="tab-console"):
                        yield RichLog(id="console", markup=False, wrap=True)
                    with TabPane("Cambios (diff)", id="tab-diff"):
                        with VerticalScroll():
                            yield Static(
                                "Marca reglas en FALLA y pulsa «Simular» o «Plan de fixes» para "
                                "ver aquí el diff de cada cambio. La auditoría no cambia nada.",
                                id="diff-view",
                                classes="hint",
                            )
                    with TabPane("Backups", id="tab-backups"):
                        with VerticalScroll():
                            yield Static(
                                "Esta sesión todavía no ha aplicado cambios ni creado copias.",
                                id="backups-view",
                                classes="hint",
                            )
            with VerticalScroll(id="right", classes="panel"):
                yield Static(id="detail")
        with Horizontal(id="actions"):
            yield Static(id="selinfo")
            yield Button("Perfil", id="profile-btn", variant="default")
            yield Button("Simular (dry-run)", id="dryrun", variant="default")
            yield Button("Plan de fixes", id="plan-btn", variant="primary")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#score").border_title = "Puntuación"
        self.query_one("#cats").border_title = "Categorías"
        self.query_one("#right").border_title = "Detalle de la regla"
        self.query_one("#bottom").border_title = "Actividad"
        self.query_one("#dryrun", Button).tooltip = "Calcula el plan en el servidor sin aplicarlo"
        table = self.query_one("#rules", DataTable)
        table.add_column(" ", key="mark", width=3)
        table.add_column("Estado", key="status", width=15)
        table.add_column("Severidad", key="severity", width=9)
        table.add_column("Regla", key="rule")
        table.add_column("ID", key="id")
        console = self.query_one("#console", RichLog)
        for line in self.egida.console_lines:
            console.write(line)
        self.step = "Conexión"
        self.refresh_header()
        self.refresh_selection()
        self.query_one("#detail", Static).update(
            Text("Selecciona una regla para ver su detalle.", style="dim")
        )
        self.action_reaudit()

    # ------------------------------------------------------------------ rendering
    def write_console(self, line: Text) -> None:
        self.query_one("#console", RichLog).write(line)

    def _info(self, message: str, style: str = "") -> None:
        line = info_line(message, style)
        self.egida.console_lines.append(line)
        self.write_console(line)

    def refresh_header(self) -> None:
        settings, facts, report = self.session.settings, self.session.facts, self.session.report
        bar = Text()
        bar.append((facts.hostname if facts else None) or settings.label, style="bold")
        if not settings.local:
            port = f":{settings.port}" if settings.port != 22 else ":22"
            bar.append(f" {settings.host}{port}", style="dim")
        bar.append("   SO ", style="dim")
        bar.append((facts.distribution_name or facts.distribution if facts else None) or "—")
        bar.append("   usuario ", style="dim")
        bar.append((facts.user if facts else None) or settings.user or "—")
        bar.append(f" ({self._privilege_summary()})", style="dim")
        if not settings.local:
            bar.append("   auth ", style="dim")
            bar.append(AUTH_LABEL[settings.auth])
            if settings.proxy_jump:
                bar.append(f" vía {settings.proxy_jump}", style="dim")
        if settings.local:
            bar.append("   ● equipo local", style=GREEN_T)
        elif self.session.connected:
            bar.append("   ● SSH conectado", style=GREEN_T)
        else:
            bar.append("   ● sin conexión", style=RED)
        bar.append("\n")
        current = STEPS.index(self.step)
        for index, step in enumerate(STEPS):
            if index:
                bar.append("  ")
            if step == "Informe" and self.exported:
                bar.append(f"✔ {step}", style=GREEN_T)
            elif step == self.step:
                bar.append(f"● {step}", style=f"bold {GOLD}")
            elif index < current:
                bar.append(f"✔ {step}", style=GREEN_T)
            else:
                bar.append(f"○ {step}", style="dim")
        if report is not None:
            seconds = (report.finished_at - report.started_at).total_seconds()
            bar.append(f"   perfil {self.session.settings.profile} · {seconds:.1f} s", style="dim")
        self.query_one("#serverbar", Static).update(bar)
        self.query_one("#profile-btn", Button).label = f"Perfil: {settings.profile} ▾"

    def _privilege_summary(self) -> str:
        report = self.session.report
        if report is None:
            mode = self.session.settings.privilege_mode.value
            return "sin elevación" if mode == "standard-user" else f"{mode}, pendiente"
        if report.authorization_status == "authorized":
            return METHOD_LABEL.get(report.authorization_method, report.authorization_method)
        return AUTHORIZATION_LABEL.get(report.authorization_status, report.authorization_status)

    def refresh_score(self) -> None:
        report = self.session.report
        text = Text()
        if report is None:
            text.append("Auditando…", style="dim")
            self.query_one("#score", Static).update(text)
            return
        counts: dict[ResultStatus, int] = {}
        for result in report.results:
            counts[result.status] = counts.get(result.status, 0) + 1
        score = self.session.score
        if score is None:
            text.append("—", style=f"bold {GOLD}")
            text.append("  sin veredictos automáticos", style="dim")
        else:
            text.append(str(score), style=f"bold {GOLD}")
            text.append("/100", style="dim")
        scored = counts.get(ResultStatus.PASS, 0) + counts.get(ResultStatus.FAIL, 0)
        text.append(f"   sobre {scored}/{len(report.results)} reglas\n", style="dim")
        filled = round((score or 0) / 5)
        text.append("█" * filled, style=GREEN_T)
        text.append("█" * (20 - filled), style="#3a3b42")
        text.append("\n")
        text.append(f"✔ {counts.get(ResultStatus.PASS, 0)} pasan", style=GREEN_T)
        text.append("  ")
        text.append(f"✖ {counts.get(ResultStatus.FAIL, 0)} fallan", style=RED)
        text.append("\n")
        text.append(f"? {counts.get(ResultStatus.MANUAL, 0)} manuales", style=BLUE)
        text.append("  ")
        text.append(f"! {counts.get(ResultStatus.ERROR, 0)} errores", style=ORANGE)
        text.append("\n")
        text.append(f"○ {counts.get(ResultStatus.NOT_CHECKED, 0)} sin comprobar", style=GOLD)
        text.append("  ")
        text.append(f"– {counts.get(ResultStatus.NOT_APPLICABLE, 0)} no aplican", style="dim")
        self.query_one("#score", Static).update(text)

    def refresh_categories(self) -> None:
        tree = self.query_one("#cats", Tree)
        tree.clear()
        rules = self.session.rules
        tree.root.set_label(Text.assemble("Todas  ", (str(len(rules)), "dim")))
        tree.root.data = None
        categories: dict[str, list[AuditRule]] = {}
        for rule in rules:
            categories.setdefault(rule.category, []).append(rule)
        for category, members in categories.items():
            failed = sum(
                1
                for rule in members
                if (result := self.session.result_for(rule.id)) is not None
                and result.status == ResultStatus.FAIL
            )
            label = Text(category_label(category) + " ")
            if failed:
                label.append(str(failed), style=RED)
            else:
                label.append("✔", style=GREEN_T)
            label.append(f" / {len(members)}", style="dim")
            tree.root.add_leaf(label, data=category)
        tree.root.expand()

    def visible_rules(self) -> list[AuditRule]:
        statuses = FILTERS[self.filter_index][1]
        visible: list[AuditRule] = []
        for rule in self.session.rules:
            if self.category is not None and rule.category != self.category:
                continue
            result = self.session.result_for(rule.id)
            if statuses is not None and (result is None or result.status not in statuses):
                continue
            visible.append(rule)
        return visible

    def refresh_table(self) -> None:
        table = self.query_one("#rules", DataTable)
        current = self._cursor_rule_id()
        table.clear()
        for rule in self.visible_rules():
            result = self.session.result_for(rule.id)
            table.add_row(
                self._mark(rule.id),
                status_text(result.status if result else None),
                severity_text(rule.severity),
                Text(rule.title),
                Text(rule.id, style="dim"),
                key=rule.id,
            )
        scope = category_label(self.category) if self.category else "todas las categorías"
        table.border_title = (
            f"Reglas · perfil {self.session.settings.profile} · {scope} · "
            f"filtro: {FILTERS[self.filter_index][0]}"
        )
        if current is not None and current in table.rows:
            table.move_cursor(row=table.get_row_index(current))
        self._show_detail(self._cursor_rule_id())

    def _mark(self, rule_id: str) -> Text:
        result = self.session.result_for(rule_id)
        if result is None or result.status != ResultStatus.FAIL:
            return Text(" ─ ", style="dim")
        if rule_id in self.selected:
            return Text("[x]", style=f"bold {BLUE}")
        return Text("[ ]", style="dim")

    def refresh_selection(self) -> None:
        rules = [rule for rule in self.session.rules if rule.id in self.selected]
        info = Text()
        if rules:
            info.append(counted(len(rules), "seleccionada", "seleccionadas"), style=f"bold {BLUE}")
            for severity, (label, style) in SEVERITY_STYLE.items():
                count = sum(1 for rule in rules if rule.severity == severity)
                if count:
                    info.append(f"  {count} {label.lower()}", style=style)
            ssh = sum(1 for rule in rules if rule.flags.get("affects_ssh"))
            if ssh:
                affects = counted(ssh, "afecta", "afectan")
                info.append(f"  ·  {affects} al acceso SSH", style=ORANGE)
        else:
            info.append("Marca con espacio las reglas en FALLA para planificar fixes", style="dim")
        self.query_one("#selinfo", Static).update(info)
        self.query_one("#plan-btn", Button).label = (
            f"Plan de fixes ({len(rules)})" if rules else "Plan de fixes"
        )

    def _cursor_rule_id(self) -> str | None:
        table = self.query_one("#rules", DataTable)
        if table.row_count == 0:
            return None
        try:
            row_key, _ = table.coordinate_to_cell_key(table.cursor_coordinate)
        except Exception:  # noqa: BLE001 - an empty or stale cursor simply has no rule
            return None
        return str(row_key.value)

    def _show_detail(self, rule_id: str | None) -> None:
        detail = self.query_one("#detail", Static)
        rule = next((item for item in self.session.rules if item.id == rule_id), None)
        if rule is None:
            detail.update(Text("Selecciona una regla para ver su detalle.", style="dim"))
            return
        detail.update(rule_detail(rule, self.session.result_for(rule.id)))

    def _set_step(self, step: str) -> None:
        self.step = step
        self.refresh_header()

    def _set_busy(self, busy: bool) -> None:
        self.busy = busy
        for button_id in ("#profile-btn", "#plan-btn", "#dryrun"):
            self.query_one(button_id, Button).disabled = busy

    # ------------------------------------------------------------------ events
    @on(DataTable.RowHighlighted, "#rules")
    def _row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        self._show_detail(str(event.row_key.value))

    @on(Tree.NodeSelected, "#cats")
    def _category_selected(self, event: Tree.NodeSelected[object]) -> None:
        self.category = event.node.data if isinstance(event.node.data, str) else None
        self.refresh_table()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "profile-btn":
            self.action_profile()
        elif event.button.id == "plan-btn":
            self.action_plan()
        elif event.button.id == "dryrun":
            self.action_simulate()

    # ------------------------------------------------------------------ actions
    def action_reaudit(self) -> None:
        if not self.busy:
            self.run_worker(self._audit(), exclusive=True, group="audit")

    async def _audit(self) -> None:
        self._set_busy(True)
        try:
            self._set_step("Exploración")
            self._info("Explorando el sistema (solo lectura)…")
            await self.session.explore()
            self._set_step("Auditoría")
            self._info(f"Auditando con el perfil {self.session.settings.profile}…")
            self.refresh_score()
            report = await self.session.audit()
            failing = {
                result.rule_id for result in report.results if result.status == ResultStatus.FAIL
            }
            self.selected &= failing
            self.refresh_score()
            self.refresh_categories()
            self.refresh_table()
            self.refresh_selection()
            self._set_step("Fixes")
            seconds = (report.finished_at - report.started_at).total_seconds()
            self._info(
                f"Auditoría completada en {seconds:.1f} s · {len(report.results)} reglas · "
                "solo lectura",
                GREEN_T,
            )
            if report.authorization_detail:
                self._info(f"Privilegios: {report.authorization_detail}", "dim")
            for error in report.execution_errors:
                self._info(error, ORANGE)
            recent = recent_from_session(self.session)
            if recent is not None:
                self.egida.recents.record(recent)
        except (EgidaError, OSError, ValueError, RuntimeError) as exc:
            self._info(f"La auditoría no pudo completarse: {exc}", RED)
            self.notify(str(exc), title="Auditoría", severity="error")
        except Exception as exc:  # noqa: BLE001 - keep the session usable after a bug
            self._info(f"Error inesperado ({type(exc).__name__}): {exc}", RED)
            self.notify(type(exc).__name__, title="Auditoría", severity="error")
        finally:
            self._set_busy(False)
            self.refresh_header()

    def action_toggle_mark(self) -> None:
        rule_id = self._cursor_rule_id()
        if rule_id is None:
            return
        result = self.session.result_for(rule_id)
        if result is None or result.status != ResultStatus.FAIL:
            self.notify("Solo se pueden marcar reglas en FALLA.", severity="warning")
            return
        self.selected ^= {rule_id}
        self.query_one("#rules", DataTable).update_cell(rule_id, "mark", self._mark(rule_id))
        self.refresh_selection()

    def action_filter(self) -> None:
        self.filter_index = (self.filter_index + 1) % len(FILTERS)
        self.refresh_table()

    def action_profile(self) -> None:
        if self.busy:
            return

        def chosen(profile: str | None) -> None:
            if profile and profile != self.session.settings.profile:
                self.session.settings = self.session.settings.with_profile(profile)
                self.selected.clear()
                self.category = None
                self.refresh_header()
                self.action_reaudit()

        self.app.push_screen(
            ProfileDialog(profile_names(self.session.root), self.session.settings.profile),
            chosen,
        )

    def action_plan(self) -> None:
        self._start_apply(simulate=False)

    def action_simulate(self) -> None:
        self._start_apply(simulate=True)

    # ------------------------------------------------------------------ apply mode
    def _start_apply(self, *, simulate: bool) -> None:
        """Ask for the secrets this flow needs, then plan on the host (nothing changes)."""
        if self.busy:
            self.notify("Espera a que termine la operación en curso.", severity="warning")
            return
        rules = [rule for rule in self.session.rules if rule.id in self.selected]
        if not rules:
            self.notify("Marca con espacio alguna regla en FALLA.", severity="warning")
            return
        facts = self.session.facts
        needs_sudo = not self.session.settings.local and not (facts and facts.uid == 0)
        needs_ssh = self.session.needs_ssh_password(rules)
        key = self.session.settings.key_filename
        key = key if self.session.needs_key_passphrase(rules) else None

        def got(credentials: ApplyCredentials | None) -> None:
            if credentials is not None:
                self.run_worker(
                    self._plan(rules, credentials, simulate), exclusive=True, group="apply"
                )

        if needs_sudo or needs_ssh or key:
            dialog = ApplyAuthDialog(
                self.session.settings.label, sudo=needs_sudo, ssh=needs_ssh, key=key
            )
            self.app.push_screen(dialog, got)
        else:
            got(ApplyCredentials())

    async def _plan(
        self, rules: list[AuditRule], credentials: ApplyCredentials, simulate: bool
    ) -> None:
        self._set_busy(True)
        try:
            if not simulate:
                # Before anything else: an apply that cannot record its run must not start.
                self.session.check_record_dir()
            self._info("Calculando el plan: lectura con sudo, sin cambios en el servidor…")
            session = await self.session.plan(rules, credentials)
        except Exception as exc:  # noqa: BLE001 - report and keep the session usable
            self._apply_failed("El plan no pudo calcularse", exc)
            return
        finally:
            self._set_busy(False)
        self._offer(rules, session.plan, credentials, simulate)

    def _offer(
        self,
        rules: list[AuditRule],
        plan: list[PlannedChange],
        credentials: ApplyCredentials,
        simulate: bool,
    ) -> None:
        self.query_one("#diff-view", Static).update(plan_text(plan) if plan else "Nada que hacer.")
        if not plan:
            self.notify("Ninguna regla seleccionada falla ya: nada que aplicar.")
            return

        def decided(apply: bool | None) -> None:
            if apply:
                self.run_worker(
                    self._apply(rules, plan, credentials), exclusive=True, group="apply"
                )

        self.app.push_screen(
            PlanDialog(plan, self.session.settings.label, simulate=simulate), decided
        )

    async def _apply(
        self, rules: list[AuditRule], approved: list[PlannedChange], credentials: ApplyCredentials
    ) -> None:
        self._set_busy(True)
        self._set_step("Aplicar")
        ready = sum(change.status == ChangeStatus.READY for change in approved)
        try:
            changes = counted(ready, "cambio", "cambios")
            self._info(f"Aplicando {changes} con copia de seguridad y verificación…", GOLD)
            session = await self.session.apply(rules, approved, credentials)
        except RunRecordError as exc:
            # The record failed partway: still show what each change did to the server.
            if exc.run is not None:
                self._show_run(exc.run, recorded=False)
            self._apply_failed("El registro local no pudo escribirse", exc)
            return
        except Exception as exc:  # noqa: BLE001 - report and keep the session usable
            self._apply_failed("El modo aplicar se detuvo", exc)
            return
        finally:
            self._set_busy(False)
        if session.run is None:
            self._info("El servidor cambió desde el plan: no se aplicó nada.", ORANGE)
            self.notify("Revisa el nuevo plan antes de aplicar.", title="Plan", severity="warning")
            self._offer(rules, session.plan, credentials, simulate=False)
            return
        self._show_run(session.run)
        directory = self.session.last_run_dir

        def closed(undo_now: bool | None) -> None:
            if undo_now and directory is not None:
                manifest = directory / "manifest.json"
                self._start_undo(RecordedRun(manifest, load_manifest(manifest)))
            else:
                self.action_reaudit()

        self.app.push_screen(ApplyResultDialog(session.run, directory), closed)

    # ------------------------------------------------------------------ undo
    def action_undo(self) -> None:
        if self.busy:
            self.notify("Espera a que termine la operación en curso.", severity="warning")
            return

        def chosen(recorded: RecordedRun | None) -> None:
            if recorded is not None:
                self._start_undo(recorded)

        self.app.push_screen(
            RunsDialog(self.session.recorded_runs(), self.session.settings.label), chosen
        )

    def _start_undo(self, recorded: RecordedRun) -> None:
        """Ask for the secrets the undo needs, then undo the run's live changes."""
        if not recorded.applied:
            self.notify("Esa ejecución no tiene cambios aplicados.", severity="warning")
            return
        facts = self.session.facts
        needs_sudo = not self.session.settings.local and not (facts and facts.uid == 0)
        needs_ssh = self.session.undo_needs_ssh_password(recorded.run)
        key = self.session.settings.key_filename
        key = key if self.session.undo_needs_key_passphrase(recorded.run) else None

        def got(credentials: ApplyCredentials | None) -> None:
            if credentials is not None:
                self.run_worker(self._undo(recorded, credentials), exclusive=True, group="apply")

        if needs_sudo or needs_ssh or key:
            dialog = ApplyAuthDialog(
                self.session.settings.label, sudo=needs_sudo, ssh=needs_ssh, undo=True, key=key
            )
            self.app.push_screen(dialog, got)
        else:
            got(ApplyCredentials())

    async def _undo(self, recorded: RecordedRun, credentials: ApplyCredentials) -> None:
        # Before the undo, which updates the run in place: only these changes are acted on;
        # the others were rolled back or failed when applied.
        acted = {change.index for change in recorded.run.applied}
        self._set_busy(True)
        try:
            changes = counted(recorded.applied, "cambio", "cambios")
            self._info(f"Deshaciendo {changes} de {recorded.run.run_id}…", GOLD)
            undone = await self.session.undo(recorded, credentials)
        except RunRecordError as exc:
            # The undo ran but its record failed: still show what each undo did.
            if exc.run is not None:
                self._show_undo(exc.run, acted, recorded=False)
            self._apply_failed("El registro local no pudo actualizarse", exc)
            return
        except Exception as exc:  # noqa: BLE001 - report and keep the session usable
            self._apply_failed("No se pudo deshacer", exc)
            return
        finally:
            self._set_busy(False)
        undone = self._show_undo(undone, acted)
        self.app.push_screen(
            ApplyResultDialog(undone, recorded.manifest.parent, undo=True),
            lambda _closed: self.action_reaudit(),
        )

    def _show_undo(self, undone: ApplyRun, acted: set[int], *, recorded: bool = True) -> ApplyRun:
        """Log what the undo did to the changes numbered ``acted``; returns only those."""
        undone = undone.model_copy(
            update={"changes": [c for c in undone.changes if c.index in acted]}
        )
        for change in undone.changes:
            style = GREEN_T if change.status == ChangeStatus.ROLLED_BACK else ORANGE
            detail = f" ({change.error})" if change.error else ""
            self._info(f"deshacer {change.rule_id}: {change.status.value}{detail}", style)
        if any(change.status == ChangeStatus.UNDO_FAILED for change in undone.changes):
            where = "rollback.sh" if recorded else "el servidor"
            self.notify(f"Un deshacer falló: revisa {where}.", severity="error", timeout=30)
        return undone

    def _show_run(self, run: ApplyRun, *, recorded: bool = True) -> None:
        for change in run.changes:
            if change.status == ChangeStatus.NOOP:
                continue
            style = GREEN_T if change.status == ChangeStatus.APPLIED else ORANGE
            detail = f" ({change.error})" if change.error else ""
            self._info(f"{change.rule_id}: {change.status.value}{detail}", style)
        text = Text()
        directory = self.session.last_run_dir if recorded else None
        if directory is not None:
            text.append("Registro local: ", style="dim")
            text.append(f"{directory}\n")
        text.append("Copias en el servidor: ", style="dim")
        text.append(f"{run.backup_dir}\n")
        for change in run.changes:
            for backup in change.backups:
                text.append(f"  {backup.path} → {backup.server_copy}\n")
        self.query_one("#backups-view", Static).update(text)
        if any(change.status == ChangeStatus.UNDO_FAILED for change in run.changes):
            where = "rollback.sh" if recorded else "el servidor"
            self.notify(f"Un deshacer falló: revisa {where}.", severity="error", timeout=30)

    def _apply_failed(self, what: str, exc: Exception) -> None:
        known = isinstance(exc, EgidaError | OSError | ValueError | RuntimeError)
        message = str(exc) if known else f"error inesperado ({type(exc).__name__}): {exc}"
        self._info(f"{what}: {message}", RED)
        self.notify(message, title="Modo aplicar", severity="error")

    def action_export(self) -> None:
        report = self.session.report
        if report is None or self.busy:
            self.notify("Espera a que termine la auditoría.", severity="warning")
            return
        facts = self.session.facts
        host = (facts.hostname if facts else None) or self.session.settings.host

        def exported(path: Path | None) -> None:
            if path is not None:
                self.exported = True
                self._set_step("Informe")
                self._info(f"Informe escrito en {path}", GREEN_T)

        self.app.push_screen(ExportDialog(report, self.session.root, host), exported)

    def action_sudoers(self) -> None:
        if self.session.report is None or self.busy:
            self.notify("Espera a que termine la auditoría.", severity="warning")
            return
        facts = self.session.facts
        user = (facts.user if facts else None) or self.session.settings.user
        host = (facts.hostname if facts else None) or self.session.settings.host

        def saved(path: Path | None) -> None:
            if path is not None:
                self._info(f"Allowlist de sudoers guardada en {path}", GREEN_T)

        self.app.push_screen(SudoersDialog(user, self.session.rules, facts, host), saved)

    def action_backups(self) -> None:
        self.query_one("#bottom", TabbedContent).active = "tab-backups"

    async def action_new_connection(self) -> None:
        await self.egida.close_session()
        self.app.pop_screen()
