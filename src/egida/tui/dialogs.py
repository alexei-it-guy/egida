"""Modal dialogs of the EGIDA TUI."""

from datetime import datetime
from pathlib import Path

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Input, Label, Select, Static, TextArea

from egida.core.models import AuditReport, AuditRule, TargetFacts
from egida.execution.ssh import HostKeyProbe
from egida.privileges.sudoers import privileged_commands, render_sudoers
from egida.remediation.models import ApplyRun, ChangeStatus, PlannedChange
from egida.reporting.html import write_html
from egida.reporting.json import write_json
from egida.reporting.markdown import write_markdown
from egida.tui.inputs import TextInput
from egida.tui.session import ApplyCredentials, RecordedRun, check_key_passphrase
from egida.tui.theme import GOLD, GREEN_T, ORANGE, RED, agree, change_text, counted

REPORT_FORMATS = (("JSON", "json"), ("Markdown", "md"), ("HTML", "html"))


class _Dialog[T](ModalScreen[T]):
    """A centred dialog box; Escape cancels it with ``None``-like ``cancel_value``."""

    BINDINGS = [("escape", "cancel", "Cancelar")]
    cancel_value: object = None

    def __init__(self, title: str) -> None:
        super().__init__(classes="dialog-screen")
        self.dialog_title = title

    def on_mount(self) -> None:
        self.query_one(".dialog").border_title = self.dialog_title

    def action_cancel(self) -> None:
        self.dismiss(self.cancel_value)  # type: ignore[arg-type]


class HostKeyDialog(_Dialog[bool]):
    """Show an unknown host key; nothing is saved and no credential is sent unless accepted."""

    cancel_value = False

    def __init__(self, probe: HostKeyProbe) -> None:
        super().__init__("Clave de host desconocida")
        self.probe = probe

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Static(
                Text.assemble(
                    ("Servidor  ", "dim"),
                    (f"{self.probe.host}:{self.probe.port}", "bold"),
                    ("\nHuella    ", "dim"),
                    (self.probe.fingerprint, f"bold {GOLD}"),
                )
            )
            yield Static(
                "\nComprueba esta huella por un canal de confianza (consola del servidor, "
                "panel del proveedor) antes de aceptarla. Una huella distinta puede indicar un "
                "ataque man-in-the-middle. EGIDA guardará la clave y solo entonces enviará "
                "credenciales.",
                classes="hint",
            )
            with Horizontal(classes="dialog-buttons"):
                yield Button("Cancelar", id="cancel-host-key", variant="default")
                yield Button("Aceptar y guardar clave", id="accept-host-key", variant="warning")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "accept-host-key")


class InventoryDialog(_Dialog[Path | None]):
    def __init__(self) -> None:
        super().__init__("Importar inventario")

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Label("Fichero YAML de inventario", classes="lbl")
            yield TextInput(placeholder="inventario.yaml", id="inventory-path")
            yield Static(
                "Formato: lista de destinos (user, host, port, proxy_jump), con o sin la "
                "clave 'targets'. Solo se añaden a la lista; no se conecta a ninguno.",
                classes="hint",
            )
            yield Static("", id="dialog-error", classes="error")
            with Horizontal(classes="dialog-buttons"):
                yield Button("Cancelar", id="cancel", variant="default")
                yield Button("Importar", id="confirm", variant="primary")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel":
            self.dismiss(None)
        else:
            self._submit()

    def on_input_submitted(self) -> None:
        self._submit()

    def _submit(self) -> None:
        value = self.query_one("#inventory-path", Input).value.strip()
        path = Path(value).expanduser() if value else None
        if path is None or not path.is_file():
            self.query_one("#dialog-error", Static).update("No existe ese fichero.")
            return
        self.dismiss(path)


class ProfileDialog(_Dialog[str | None]):
    def __init__(self, profiles: list[str], current: str) -> None:
        super().__init__("Perfil de auditoría")
        self.profiles = profiles
        self.current = current

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Label("Perfil", classes="lbl")
            yield Select(
                [(name, name) for name in self.profiles],
                value=self.current,
                allow_blank=False,
                id="profile-select",
            )
            yield Static(
                "Al cambiar de perfil se vuelve a auditar el servidor con la misma conexión.",
                classes="hint",
            )
            with Horizontal(classes="dialog-buttons"):
                yield Button("Cancelar", id="cancel", variant="default")
                yield Button("Re-auditar", id="confirm", variant="primary")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel":
            self.dismiss(None)
        else:
            self.dismiss(str(self.query_one("#profile-select", Select).value))


def default_report_name(host: str, extension: str, now: datetime | None = None) -> str:
    stamp = (now or datetime.now()).strftime("%Y%m%d-%H%M")
    safe_host = "".join(char if char.isalnum() or char in ".-" else "_" for char in host)
    return f"egida-{safe_host}-{stamp}.{extension}"


def write_report(report: AuditReport, destination: Path, extension: str, root: Path) -> None:
    if extension == "json":
        write_json(report, destination)
    elif extension == "md":
        write_markdown(report, destination)
    elif extension == "html":
        write_html(report, destination, root / "templates" / "reports")
    else:
        raise ValueError(f"unsupported report format: {extension}")


class ExportDialog(_Dialog[Path | None]):
    """Write the report; relative paths are resolved against the working directory."""

    def __init__(self, report: AuditReport, root: Path, host: str) -> None:
        super().__init__("Exportar informe")
        self.report = report
        self.root = root
        self.host = host

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Label("Formato", classes="lbl")
            yield Select(REPORT_FORMATS, value="html", allow_blank=False, id="report-format")
            yield Label("Fichero", classes="lbl")
            yield TextInput(value=default_report_name(self.host, "html"), id="report-path")
            yield Static(f"Carpeta actual: {Path.cwd()}", classes="hint", markup=False)
            yield Static("", id="dialog-error", classes="error")
            with Horizontal(classes="dialog-buttons"):
                yield Button("Cancelar", id="cancel", variant="default")
                yield Button("Exportar", id="confirm", variant="primary")

    def on_select_changed(self, event: Select.Changed) -> None:
        path_input = self.query_one("#report-path", Input)
        stem = Path(path_input.value).with_suffix("")
        path_input.value = f"{stem}.{event.value}"

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel":
            self.dismiss(None)
        else:
            self._export()

    def on_input_submitted(self) -> None:
        self._export()

    def _export(self) -> None:
        error = self.query_one("#dialog-error", Static)
        value = self.query_one("#report-path", Input).value.strip()
        if not value:
            error.update("Indica el fichero de destino.")
            return
        destination = Path(value).expanduser()
        if not destination.is_absolute():
            destination = Path.cwd() / destination
        if destination.exists():
            error.update("Ese fichero ya existe; elige otro nombre.")
            return
        extension = str(self.query_one("#report-format", Select).value)
        try:
            write_report(self.report, destination, extension, self.root)
        except (OSError, ValueError) as exc:
            error.update(f"No se pudo escribir el informe: {exc}")
            return
        self.dismiss(destination)


class SudoersDialog(_Dialog[Path | None]):
    """Show the least-privilege sudoers allowlist for the audited profile; EGIDA never
    installs it."""

    def __init__(self, user: str, rules: list[AuditRule], facts: TargetFacts | None, host: str):
        super().__init__("Allowlist de sudoers")
        self.user = user
        self.host = host
        self.text = ""
        self.problem: str | None = None
        try:
            self.text = render_sudoers(
                user,
                privileged_commands(rules, facts),
                facts.tool_paths if facts else None,
                source=f"discovered on {host}",
            )
        except ValueError as exc:
            self.problem = str(exc)

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog", id="sudoers-dialog"):
            if self.problem:
                yield Static(f"No se puede generar: {self.problem}", classes="error")
            else:
                yield Static(
                    f"Comandos exactos que necesita el perfil para {self.user}. Revísalo e "
                    "instálalo tú con 'visudo -f'; EGIDA nunca lo aplica.",
                    classes="hint",
                    markup=False,
                )
                yield TextArea(self.text, read_only=True, id="sudoers-text")
                yield Label("Guardar en", classes="lbl")
                yield TextInput(value=f"egida-audit-{self.host}.sudoers", id="sudoers-path")
            yield Static("", id="dialog-error", classes="error")
            with Horizontal(classes="dialog-buttons"):
                yield Button("Cerrar", id="cancel", variant="default")
                yield Button(
                    "Guardar", id="confirm", variant="primary", disabled=bool(self.problem)
                )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel":
            self.dismiss(None)
            return
        error = self.query_one("#dialog-error", Static)
        destination = Path(self.query_one("#sudoers-path", Input).value.strip()).expanduser()
        if not destination.name:
            error.update("Indica el fichero de destino.")
            return
        if not destination.is_absolute():
            destination = Path.cwd() / destination
        if destination.exists():
            error.update("Ese fichero ya existe; elige otro nombre.")
            return
        try:
            # sudoers rejects CRLF, so never let Windows translate line endings.
            destination.write_text(self.text, encoding="utf-8", newline="\n")
        except OSError as exc:
            error.update(f"No se pudo guardar: {exc}")
            return
        self.dismiss(destination)


class ApplyAuthDialog(_Dialog[ApplyCredentials | None]):
    """Ask for the secrets one plan-and-apply or undo flow needs; they are never stored."""

    def __init__(
        self,
        target_label: str,
        *,
        sudo: bool,
        ssh: bool,
        undo: bool = False,
        key: str | None = None,
    ) -> None:
        """``key``: the encrypted key the new-connection test logs in with, if any."""
        super().__init__(f"{'Deshacer' if undo else 'Modo aplicar'} · {target_label}")
        self.sudo = sudo
        self.ssh = ssh
        self.undo = undo
        self.key = key

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Static(
                "EGIDA deshará los cambios con sudo completo, el más reciente primero."
                if self.undo
                else "Para calcular el plan EGIDA vuelve a comprobar las reglas con sudo "
                "completo; nada cambia hasta que confirmes el plan.",
                classes="hint",
            )
            if self.sudo:
                yield Label("Contraseña de sudo", classes="lbl")
                yield TextInput(
                    password=True, id="sudo-password", placeholder="vacía si no la pide"
                )
            if self.ssh:
                yield Label("Contraseña SSH (prueba de nueva conexión)", classes="lbl")
                yield TextInput(password=True, id="ssh-password")
            if self.key:
                yield Label("Passphrase de la clave (prueba de nueva conexión)", classes="lbl")
                yield TextInput(password=True, id="key-passphrase")
            if self.ssh or self.key:
                yield Static(
                    "Hay cambios que afectan al acceso SSH: tras cada uno EGIDA abre una "
                    "conexión nueva con tus credenciales antes de confirmarlo, también al "
                    "deshacer.",
                    classes="hint",
                )
            yield Static(
                "Se usan solo en memoria durante esta operación y no se guardan.", classes="hint"
            )
            yield Static("", id="dialog-error", classes="error")
            with Horizontal(classes="dialog-buttons"):
                yield Button("Cancelar", id="cancel", variant="default")
                yield Button(
                    "Deshacer" if self.undo else "Calcular plan",
                    id="confirm",
                    variant="warning" if self.undo else "primary",
                )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel":
            self.dismiss(None)
        else:
            self._submit()

    def on_input_submitted(self) -> None:
        self._submit()

    def _submit(self) -> None:
        sudo = self.query_one("#sudo-password", Input).value if self.sudo else ""
        ssh = self.query_one("#ssh-password", Input).value if self.ssh else ""
        error = self.query_one("#dialog-error", Static)
        if self.ssh and not ssh:
            error.update("Escribe la contraseña SSH: sin ella no hay prueba de nueva conexión.")
            return
        passphrase = None
        if self.key:
            try:
                passphrase = check_key_passphrase(
                    self.key, self.query_one("#key-passphrase", Input).value
                )
            except ValueError as exc:
                error.update(str(exc))
                return
        self.dismiss(
            ApplyCredentials(
                sudo_password=sudo or None, ssh_password=ssh or None, key_passphrase=passphrase
            )
        )


def plan_text(plan: list[PlannedChange]) -> Text:
    """Each change with its status, notes and diff, as plain text (diffs come from the host)."""
    text = Text()
    for change in plan:
        text.append(f"{change.index}. {change.rule_id}  ", style="bold")
        text.append_text(change_text(change.status))
        text.append("\n")
        for note in (change.reason, *change.warnings):
            if note:
                text.append(f"   {note}\n", style="dim")
        for line in change.diff.splitlines():
            style = GREEN_T if line.startswith("+") else RED if line.startswith("-") else ""
            text.append(f"   {line}\n", style=style)
        text.append("\n")
    return text


class PlanDialog(_Dialog[bool]):
    """The plan EGIDA computed on the host: each change, its diff and its risks.

    Diffs and targets come from the server, so they are shown as plain text, never markup.
    Returns True only when the user presses the apply button.
    """

    cancel_value = False
    DEFAULT_CSS = """
    #plan-dialog { width: 110; height: 90%; }
    #plan { height: auto; max-height: 8; margin-top: 1; }
    #plan-diff { height: 1fr; margin-top: 1; }
    """

    def __init__(
        self, plan: list[PlannedChange], target_label: str, *, simulate: bool = False
    ) -> None:
        title = "Simulación" if simulate else "Plan de fixes"
        super().__init__(f"{title} · {target_label}")
        self.plan = plan
        self.target_label = target_label
        self.simulate = simulate

    @property
    def ready(self) -> list[PlannedChange]:
        return [change for change in self.plan if change.status == ChangeStatus.READY]

    def compose(self) -> ComposeResult:
        ready = self.ready
        ssh = [change for change in ready if change.affects_ssh]
        summary = Text()
        noun = agree(len(self.plan), "cambio listo", "cambios listos")
        summary.append(f"{len(ready)} de {len(self.plan)} {noun}", style="bold")
        summary.append(f" en {self.target_label}.\n")
        summary.append("✔ ", style=GREEN_T)
        summary.append(
            "Cada cambio: copia de seguridad en el servidor y en local, verificación con la "
            "regla y deshacer automático si no pasa; CHANGES.md, rollback.sh y manifest.json."
        )
        if ssh:
            summary.append("\n⚠ ", style=ORANGE)
            summary.append(
                f"{counted(len(ssh), 'afecta', 'afectan')} al acceso SSH: sshd -t, "
                "temporizador de rollback en el "
                "servidor y prueba de nueva conexión antes de confirmar."
            )
        with Vertical(classes="dialog", id="plan-dialog"):
            yield Static(summary)
            yield DataTable(id="plan", cursor_type="none")
            with VerticalScroll(id="plan-diff"):
                yield Static(plan_text(self.plan))
            with Horizontal(classes="dialog-buttons"):
                yield Button("Cerrar", id="cancel", variant="default")
                if not self.simulate:
                    yield Button(
                        f"Aplicar {counted(len(ready), 'cambio', 'cambios')}",
                        id="apply-now",
                        variant="success",
                        disabled=not ready,
                    )

    def on_mount(self) -> None:
        super().on_mount()
        table = self.query_one("#plan", DataTable)
        # The target goes last: when the table is wider than the dialog, only its end is cut,
        # and the full target is in the details below.
        table.add_columns("#", "Regla", "Estado", "SSH", "Objetivo")
        for change in self.plan:
            table.add_row(
                str(change.index),
                Text(change.rule_id),
                change_text(change.status),
                Text("anti-bloqueo", style=ORANGE) if change.affects_ssh else Text("no", "dim"),
                Text(change.target or "—", overflow="ellipsis", no_wrap=True),
            )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "apply-now")


class ApplyResultDialog(_Dialog[bool]):
    """What an apply or undo run did and where it is recorded.

    After an apply with live changes it offers "Deshacer ahora": the dialog returns True.
    """

    cancel_value = False
    DEFAULT_CSS = """
    #result-body { height: auto; max-height: 70vh; }
    """

    def __init__(self, run: ApplyRun, directory: Path | None, *, undo: bool = False) -> None:
        super().__init__("Resultado de deshacer" if undo else "Resultado del modo aplicar")
        self.run = run
        self.directory = directory
        self.undo = undo

    def _status(self, status: ChangeStatus) -> Text:
        # After an undo, APPLIED means the undo did not stick: the change is still live.
        if self.undo and status == ChangeStatus.APPLIED:
            return Text("⚠ sigue aplicado", style=f"bold {ORANGE}")
        return change_text(status)

    def compose(self) -> ComposeResult:
        changes = [c for c in self.run.changes if c.status != ChangeStatus.NOOP]
        text = Text()
        for change in changes:
            text.append(f"{change.index}. {change.rule_id}  ", style="bold")
            text.append_text(self._status(change.status))
            text.append("\n")
            if change.error:
                text.append(f"   {change.error}\n", style="dim")
        if self.directory is not None:
            text.append("\nRegistro: ", style="dim")
            text.append(str(self.directory))
        if not self.undo and self.run.applied:
            text.append("\nPara deshacer más tarde: ", style="dim")
            text.append("tecla u (Deshacer) en la pantalla de auditoría")
        if any(c.status == ChangeStatus.UNDO_FAILED for c in changes):
            text.append("\n\n‼ ", style=f"bold {RED}")
            text.append(
                "Un deshacer falló: revisa el servidor y rollback.sh antes de seguir.",
                style=RED,
            )
        with Vertical(classes="dialog"):
            with VerticalScroll(id="result-body"):
                yield Static(text)
            with Horizontal(classes="dialog-buttons"):
                if not self.undo and self.run.applied:
                    yield Button("Deshacer ahora", id="undo-now", variant="warning")
                yield Button("Cerrar y re-auditar", id="cancel", variant="primary")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "undo-now")


class RunsDialog(_Dialog[RecordedRun | None]):
    """The apply runs recorded for this host; pick one to undo its live changes."""

    DEFAULT_CSS = """
    #runs-dialog { width: 110; height: 80%; }
    #runs { height: auto; max-height: 10; }
    #run-detail { height: 1fr; margin-top: 1; }
    """

    def __init__(self, runs: list[RecordedRun], target_label: str) -> None:
        super().__init__(f"Deshacer · {target_label}")
        self.runs = runs

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog", id="runs-dialog"):
            if not self.runs:
                yield Static(
                    "No hay ejecuciones del modo aplicar registradas en este equipo para este "
                    "servidor.",
                    classes="hint",
                )
            else:
                yield Static(
                    "Elige una ejecución: se deshacen los cambios que siguen aplicados, el más "
                    "reciente primero, con las mismas comprobaciones que egida apply undo.",
                    classes="hint",
                )
                yield DataTable(id="runs", cursor_type="row")
                with VerticalScroll(id="run-detail"):
                    yield Static(id="run-changes")
            with Horizontal(classes="dialog-buttons"):
                yield Button("Cerrar", id="cancel", variant="default")
                if self.runs:
                    yield Button("Deshacer", id="undo", variant="warning")

    def on_mount(self) -> None:
        super().on_mount()
        if not self.runs:
            return
        table = self.query_one("#runs", DataTable)
        table.add_columns("Fecha (UTC)", "Ejecución", "Aplicados", "Estado")
        for index, recorded in enumerate(self.runs):
            run = recorded.run
            state = (
                Text(f"{recorded.applied} por deshacer", style=GOLD)
                if recorded.applied
                else Text("nada que deshacer", style="dim")
            )
            table.add_row(
                run.started_at.strftime("%Y-%m-%d %H:%M"),
                Text(run.run_id),
                str(sum(c.status != ChangeStatus.NOOP for c in run.changes)),
                state,
                key=str(index),
            )
        table.focus()
        self._show(0)

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        self._show(int(str(event.row_key.value)))

    def _selected(self) -> RecordedRun | None:
        table = self.query_one("#runs", DataTable)
        if table.row_count == 0:
            return None
        return self.runs[table.cursor_row]

    def _show(self, index: int) -> None:
        recorded = self.runs[index]
        text = Text()
        for change in recorded.run.changes:
            if change.status == ChangeStatus.NOOP:
                continue
            text.append(f"{change.index}. {change.rule_id}  ", style="bold")
            text.append_text(change_text(change.status))
            text.append(f"  {change.target}\n", style="dim")
        text.append("\n")
        text.append(str(recorded.manifest.parent), style="dim")
        self.query_one("#run-changes", Static).update(text)
        self.query_one("#undo", Button).disabled = not recorded.applied

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(self._selected() if event.button.id == "undo" else None)
