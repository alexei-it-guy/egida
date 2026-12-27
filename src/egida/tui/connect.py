"""Connection screen: target, authentication, elevation and recent servers."""

from typing import TYPE_CHECKING, cast

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Grid, Horizontal, Vertical, VerticalScroll
from textual.screen import Screen
from textual.widgets import (
    Button,
    Checkbox,
    DataTable,
    Footer,
    Input,
    Label,
    RadioButton,
    RadioSet,
    Select,
    Static,
)

from egida.core.exceptions import EgidaError
from egida.core.inventory import load_inventory
from egida.core.models import PrivilegeMode
from egida.execution.ssh import HostKeyProbe
from egida.rules.catalogue import profile_names
from egida.tui import session as session_module
from egida.tui.dialogs import HostKeyDialog, InventoryDialog
from egida.tui.inputs import TextInput
from egida.tui.session import (
    AuditSession,
    AuthMethod,
    ConnectionSettings,
    RecentServer,
    parse_settings,
    relative_age,
)
from egida.tui.theme import GOLD, GREEN_T, RED, brand

if TYPE_CHECKING:
    from egida.tui.app import EgidaApp

ELEVATION_OPTIONS = (
    ("Sin elevación", PrivilegeMode.STANDARD_USER.value),
    ("sudo / doas NOPASSWD", PrivilegeMode.SUDO_ON_DEMAND.value),
    ("Allowlist sudoers", PrivilegeMode.RESTRICTED_ADMINISTRATOR.value),
)
AUTH_BUTTONS: dict[str, AuthMethod] = {
    "auth-key": "key",
    "auth-agent": "agent",
    "auth-password": "password",
}


def score_text(score: int | None) -> Text:
    if score is None:
        return Text("sin datos", style="dim")
    style = GREEN_T if score >= 80 else GOLD if score >= 50 else RED
    return Text(f"{score}/100", style=style)


class HostInput(TextInput):
    """Host or address field.

    With some keyboard layouts the numeric keypad's decimal key types ",". A comma is
    never valid in a host name or an IP address, so it is turned into "." when typed or
    pasted, and the keypad works for entering IPs, also when the terminal reports the key
    without text (see ``TextInput``).
    """

    def insert(self, text: str, index: int) -> None:
        super().insert(text.replace(",", "."), index)

    def replace(self, text: str, start: int, end: int) -> None:
        super().replace(text.replace(",", "."), start, end)


class ConnectScreen(Screen[None]):
    BINDINGS = [
        Binding("ctrl+o", "import_inventory", "Importar inventario"),
        Binding("ctrl+t", "test_connection", "Probar conexión"),
        Binding("ctrl+l", "audit_local", "Equipo local"),
        Binding("ctrl+q", "app.quit", "Salir"),
    ]
    CSS = """
    #wrap { align: center top; }
    #card { width: 100; max-width: 100%; height: auto; padding: 0 2 1 2; margin-top: 1; }
    #card > * { height: auto; }
    #grid { grid-size: 2; grid-columns: 1fr 1fr; grid-gutter: 0 2; height: auto; }
    #grid Vertical { height: auto; }
    #auth { height: auto; layout: horizontal; }
    #auth RadioButton { width: auto; margin-right: 2; }
    #recent { height: auto; max-height: 8; }
    #connect-status { margin-top: 1; height: auto; }
    #btns { height: 1; align: right middle; margin-top: 1; }
    """

    def __init__(self) -> None:
        super().__init__()
        self._servers: dict[str, RecentServer] = {}
        self._busy = False

    @property
    def egida(self) -> "EgidaApp":
        return cast("EgidaApp", self.app)

    def compose(self) -> ComposeResult:
        yield brand()
        with VerticalScroll(id="wrap"):
            with Vertical(id="card", classes="panel"):
                with Grid(id="grid"):
                    with Vertical():
                        yield Label("Host / IP", classes="lbl")
                        yield HostInput(placeholder="203.0.113.24", id="host")
                    with Vertical():
                        yield Label("Puerto", classes="lbl")
                        yield TextInput(value="22", id="port", type="integer")
                    with Vertical():
                        yield Label("Usuario", classes="lbl")
                        yield TextInput(placeholder="auditor", id="user")
                    with Vertical():
                        yield Label("Elevación", classes="lbl")
                        yield Select(
                            ELEVATION_OPTIONS,
                            value=PrivilegeMode.STANDARD_USER.value,
                            allow_blank=False,
                            id="privilege",
                        )
                    with Vertical():
                        yield Label("Perfil", classes="lbl")
                        profiles = profile_names(self.egida.root)
                        yield Select(
                            [(name, name) for name in profiles],
                            value="recommended" if "recommended" in profiles else profiles[0],
                            allow_blank=False,
                            id="profile",
                        )
                    with Vertical():
                        yield Label("Jump host (opcional)", classes="lbl")
                        yield HostInput(placeholder="usuario@bastion[:puerto]", id="proxy-jump")
                yield Checkbox(
                    "Autorizo las reglas privilegiadas (SUDO/ROOT) con la elevación elegida",
                    id="authorize",
                    disabled=True,
                )
                yield Label("Autenticación", classes="lbl")
                with RadioSet(id="auth"):
                    yield RadioButton("Clave privada", value=True, id="auth-key")
                    yield RadioButton("Agente SSH", id="auth-agent")
                    yield RadioButton("Contraseña", id="auth-password")
                yield Label("Fichero de clave", classes="lbl", id="key-label")
                yield TextInput(placeholder="~/.ssh/id_ed25519", id="key")
                yield Label(
                    "Passphrase de la clave (si está cifrada; no se guarda)",
                    classes="lbl",
                    id="key-passphrase-label",
                )
                yield TextInput(
                    password=True, id="key-passphrase", placeholder="vacía si no está cifrada"
                )
                yield Label("Contraseña SSH (no se guarda)", classes="lbl", id="password-label")
                yield TextInput(password=True, id="password")
                yield Label("Recientes / inventario", classes="lbl")
                yield DataTable(id="recent", cursor_type="row")
                yield Static("", id="connect-status")
                with Horizontal(id="btns"):
                    yield Button("Importar inventario", id="import", variant="default")
                    yield Button("Equipo local", id="local", variant="default")
                    yield Button("Probar conexión", id="test", variant="default")
                    yield Button("Conectar  ⏎", id="connect", variant="primary")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#card").border_title = "Nuevo servidor"
        table = self.query_one("#recent", DataTable)
        table.add_columns("Servidor", "IP", "Usuario", "SO", "Última auditoría", "Puntuación")
        self._show_auth("key")
        self.refresh_recent()
        self.query_one("#host", Input).focus()

    def on_screen_resume(self) -> None:
        self.refresh_recent()

    # ------------------------------------------------------------------ recent servers
    def refresh_recent(self, extra: list[RecentServer] | None = None) -> None:
        servers = self.egida.recents.load()
        known = {server.key for server in servers}
        inventory = [item for item in self._servers.values() if item.source == "inventory"]
        for item in [*inventory, *(extra or [])]:
            if item.key not in known:
                servers.append(item)
                known.add(item.key)
        table = self.query_one("#recent", DataTable)
        if not table.columns:
            return
        table.clear()
        self._servers = {}
        for server in servers:
            self._servers[server.key] = server
            table.add_row(
                Text(server.name or server.host, style="bold"),
                Text(f"{server.host}:{server.port}" if server.port != 22 else server.host),
                Text(server.user),
                Text(server.os or "—"),
                Text(self._age(server), style="dim"),
                score_text(server.score),
                key=server.key,
            )

    @staticmethod
    def _age(server: RecentServer) -> str:
        return "inventario" if server.source == "inventory" else relative_age(server.last_audit)

    @on(DataTable.RowSelected, "#recent")
    def _fill_from_recent(self, event: DataTable.RowSelected) -> None:
        server = self._servers.get(str(event.row_key.value))
        if server is None:
            return
        self.query_one("#host", Input).value = server.host
        self.query_one("#port", Input).value = str(server.port)
        self.query_one("#user", Input).value = server.user
        self.query_one("#proxy-jump", Input).value = server.proxy_jump or ""
        self._status(f"Datos de {server.key} cargados; pulsa Conectar.", "dim")

    # ------------------------------------------------------------------ form behaviour
    @on(RadioSet.Changed, "#auth")
    def _auth_changed(self, event: RadioSet.Changed) -> None:
        self._show_auth(AUTH_BUTTONS.get(str(event.pressed.id), "key"))

    def _show_auth(self, method: AuthMethod) -> None:
        for widget_id in ("#key-label", "#key", "#key-passphrase-label", "#key-passphrase"):
            self.query_one(widget_id).display = method == "key"
        if method != "key":
            self.query_one("#key-passphrase", Input).value = ""
        for widget_id in ("#password-label", "#password"):
            self.query_one(widget_id).display = method == "password"
        if method != "password":
            self.query_one("#password", Input).value = ""

    @on(Select.Changed, "#privilege")
    def _privilege_changed(self, event: Select.Changed) -> None:
        authorize = self.query_one("#authorize", Checkbox)
        authorize.disabled = event.value == PrivilegeMode.STANDARD_USER.value
        if authorize.disabled:
            authorize.value = False

    def _auth_method(self) -> AuthMethod:
        pressed = self.query_one("#auth", RadioSet).pressed_button
        return AUTH_BUTTONS.get(str(pressed.id) if pressed else "", "key")

    def _settings(self) -> ConnectionSettings:
        return parse_settings(
            host=self.query_one("#host", Input).value,
            port=self.query_one("#port", Input).value,
            user=self.query_one("#user", Input).value,
            auth=self._auth_method(),
            key_filename=self.query_one("#key", Input).value,
            proxy_jump=self.query_one("#proxy-jump", Input).value,
            privilege_mode=PrivilegeMode(str(self.query_one("#privilege", Select).value)),
            authorize=self.query_one("#authorize", Checkbox).value,
            profile=str(self.query_one("#profile", Select).value),
            has_password=bool(self.query_one("#password", Input).value),
        )

    def _status(self, message: str, style: str = "") -> None:
        self.query_one("#connect-status", Static).update(Text(message, style=style))

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        for button in self.query(Button):
            button.disabled = busy

    # ------------------------------------------------------------------ actions
    def on_button_pressed(self, event: Button.Pressed) -> None:
        actions = {
            "import": self.action_import_inventory,
            "local": self.action_audit_local,
            "test": self.action_test_connection,
            "connect": self.action_connect,
        }
        action = actions.get(str(event.button.id))
        if action is not None:
            action()

    @on(Input.Submitted)
    def _submitted(self) -> None:
        self.action_connect()

    def action_connect(self) -> None:
        if not self._busy:
            self.run_worker(self._connect(test_only=False), exclusive=True, group="connect")

    def action_test_connection(self) -> None:
        if not self._busy:
            self.run_worker(self._connect(test_only=True), exclusive=True, group="connect")

    def action_audit_local(self) -> None:
        if self._busy:
            return
        profile = str(self.query_one("#profile", Select).value)
        privilege = PrivilegeMode(str(self.query_one("#privilege", Select).value))
        settings = ConnectionSettings(
            local=True,
            profile=profile,
            privilege_mode=privilege,
            authorize=self.query_one("#authorize", Checkbox).value,
        )
        self.run_worker(self._open_session(settings, None, test_only=False), group="connect")

    def action_import_inventory(self) -> None:
        if not self._busy:
            self.run_worker(self._import_inventory(), group="connect")

    async def _import_inventory(self) -> None:
        path = await self.app.push_screen(InventoryDialog(), wait_for_dismiss=True)
        if path is None:
            return
        try:
            targets = load_inventory(path)
        except (OSError, ValueError) as exc:
            self._status(f"Inventario no válido: {exc}", RED)
            return
        imported = [RecentServer.from_inventory(item) for item in targets]
        for server in imported:
            self._servers.setdefault(server.key, server)
        self.refresh_recent()
        self._status(f"{len(imported)} destinos importados de {path.name}.", GREEN_T)

    async def _connect(self, *, test_only: bool) -> None:
        try:
            settings = self._settings()
        except ValueError as exc:
            self._status(str(exc), RED)
            return
        password_input = self.query_one("#password", Input)
        password = password_input.value if settings.auth == "password" else None
        passphrase = None
        if settings.key_filename:
            try:
                # Locally, before the host key check: a wrong one never reaches a server.
                passphrase = session_module.check_key_passphrase(
                    settings.key_filename, self.query_one("#key-passphrase", Input).value
                )
            except ValueError as exc:
                self._status(str(exc), RED)
                return
        await self._open_session(settings, password, test_only=test_only, passphrase=passphrase)

    async def _open_session(
        self,
        settings: ConnectionSettings,
        password: str | None,
        *,
        test_only: bool,
        passphrase: str | None = None,
    ) -> None:
        """Verify the host key, connect and either test or start the audit.

        Every exception is handled here: an escaped exception would make Textual print a
        traceback with local variables, and this frame holds the SSH password and the key
        passphrase.
        """
        self._set_busy(True)
        session: AuditSession | None = None
        try:
            if not settings.local:
                self._status("Verificando la clave del host; no se envían credenciales…", "dim")
                accepted = await session_module.enroll_unknown_host_keys(
                    host=settings.host,
                    port=settings.port,
                    known_hosts=settings.known_hosts,
                    timeout=settings.timeout,
                    confirm=self._confirm_host_key,
                    key_filename=settings.key_filename,
                    allow_agent=settings.allow_agent,
                    proxy_jump=settings.proxy_jump,
                    passphrase=passphrase,
                )
                if not accepted:
                    self._status(
                        "Clave no aceptada: no se guardó nada ni se enviaron credenciales."
                    )
                    return
            self._status(f"Conectando con {settings.label}…", "dim")
            session = self.egida.new_session(settings)
            await session.open(password, passphrase)
            password = passphrase = None
            self.query_one("#password", Input).value = ""
            self.query_one("#key-passphrase", Input).value = ""
            if test_only:
                facts = await session.explore()
                system = facts.distribution_name or facts.distribution or "SO desconocido"
                uid = facts.uid if facts.uid is not None else "?"
                message = f"Conexión correcta · {system} · usuario {facts.user or '?'} (uid {uid})"
                if facts.host_key_fingerprint:
                    message += f" · {facts.host_key_fingerprint}"
                self._status(message, GREEN_T)
                await session.close()
                return
            self._status("")
            await self.egida.start_audit(session)
            session = None
        except (EgidaError, OSError, ValueError) as exc:
            self._status(f"Error: {exc}", RED)
        except Exception as exc:  # noqa: BLE001 - never let a traceback show the password
            self._status(f"Error inesperado ({type(exc).__name__}).", RED)
        finally:
            password = passphrase = None
            if session is not None:
                try:
                    await session.close()
                except Exception:  # noqa: BLE001 - closing must not raise over the result
                    pass
            self._set_busy(False)

    async def _confirm_host_key(self, probe: HostKeyProbe) -> bool:
        return await self.app.push_screen(HostKeyDialog(probe), wait_for_dismiss=True)
