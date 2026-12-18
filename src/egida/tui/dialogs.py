"""Modal dialogs of the EGIDA TUI."""

from datetime import datetime
from pathlib import Path

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Input, Label, Select, Static, TextArea

from egida.core.models import AuditReport, AuditRule, TargetFacts
from egida.execution.ssh import HostKeyProbe
from egida.privileges.sudoers import privileged_commands, render_sudoers
from egida.reporting.html import write_html
from egida.reporting.json import write_json
from egida.reporting.markdown import write_markdown
from egida.tui.theme import GOLD, GREEN_T, ORANGE, severity_text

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
            yield Input(placeholder="inventario.yaml", id="inventory-path")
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
            yield Input(value=default_report_name(self.host, "html"), id="report-path")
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
                yield Input(value=f"egida-audit-{self.host}.sudoers", id="sudoers-path")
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


class PlanDialog(_Dialog[None]):
    """Preview of the fixes the user selected.

    Apply mode (typed fix handlers with backups, verification and anti-lockout) does not
    exist yet, so this dialog changes nothing and its apply button stays disabled.
    """

    def __init__(self, rules: list[AuditRule], target_label: str) -> None:
        super().__init__(f"Plan de fixes · {target_label}")
        self.rules = rules
        self.target_label = target_label

    def compose(self) -> ComposeResult:
        affects_ssh = [rule for rule in self.rules if rule.flags.get("affects_ssh")]
        with Vertical(classes="dialog", id="plan-dialog"):
            yield Static(
                Text.assemble(
                    (
                        "1 regla seleccionada"
                        if len(self.rules) == 1
                        else f"{len(self.rules)} reglas seleccionadas",
                        "bold",
                    ),
                    (" en ", ""),
                    (self.target_label, "bold"),
                    (".\n", ""),
                    ("⚠ ", ORANGE),
                    (
                        "El modo aplicar todavía no está disponible (fase 3): EGIDA no "
                        "modificará nada en este servidor. Este plan es solo una vista previa.",
                        "",
                    ),
                )
            )
            table: DataTable[object] = DataTable(id="plan", cursor_type="none")
            yield table
            lines = [
                Text("\nCuando exista el modo aplicar, cada cambio irá con:", style="bold"),
                Text("  ✔ copia de seguridad en el servidor y en local", style=GREEN_T),
                Text("  ✔ diff, verificación y deshacer; CHANGES.md y rollback.sh", style=GREEN_T),
            ]
            if affects_ssh:
                lines.append(
                    Text(
                        f"  ✔ {len(affects_ssh)} afectan al acceso SSH: temporizador de rollback "
                        "en el servidor y prueba de nueva conexión, obligatorios",
                        style=GREEN_T,
                    )
                )
            yield Static(Text("\n").join(lines))
            with Horizontal(classes="dialog-buttons"):
                yield Button("Cerrar", id="cancel", variant="default")
                yield Button("Aplicar ahora", id="apply-now", variant="success", disabled=True)

    def on_mount(self) -> None:
        super().on_mount()
        table = self.query_one("#plan", DataTable)
        table.add_columns("#", "Regla", "Severidad", "Acceso SSH", "Remediación")
        for index, rule in enumerate(self.rules, start=1):
            risk = (
                Text("afecta · anti-bloqueo", style=ORANGE)
                if rule.flags.get("affects_ssh")
                else Text("no", style=GREEN_T)
            )
            table.add_row(
                str(index),
                rule.id,
                severity_text(rule.severity),
                risk,
                Text(rule.remediation or "—", overflow="ellipsis", no_wrap=True),
            )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel":
            self.dismiss(None)
