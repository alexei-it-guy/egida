"""EGIDA terminal interface: connect to a server, audit it, review and apply fixes.

The TUI is a thin layer over the same orchestrator and apply engine as the CLI and runs
them in process, on Textual's event loop. Audits are read-only; the server only changes
when the user confirms a plan computed on it, through the same typed fixes, backups,
verification and anti-lockout flow as ``egida apply ssh``.
"""

from collections import deque
from pathlib import Path

from rich.text import Text
from textual.app import App

from egida.execution.base import ExecutionResult
from egida.rules.catalogue import find_project_root
from egida.tui.audit import AuditScreen, command_line
from egida.tui.connect import ConnectScreen
from egida.tui.session import (
    DEFAULT_RECENT_SERVERS,
    DEFAULT_RUNS_DIR,
    AuditSession,
    ConnectionSettings,
    RecentStore,
)
from egida.tui.theme import BASE_CSS

CONSOLE_LINES = 2000


class EgidaApp(App[None]):
    CSS = BASE_CSS
    TITLE = "EGIDA"

    def __init__(
        self,
        *,
        root: Path | None = None,
        recents: RecentStore | None = None,
        runs_dir: Path = DEFAULT_RUNS_DIR,
    ) -> None:
        super().__init__()
        self.root = root or find_project_root()
        self.runs_dir = runs_dir
        self.recents = recents or RecentStore(DEFAULT_RECENT_SERVERS)
        self.session: AuditSession | None = None
        self.console_lines: deque[Text] = deque(maxlen=CONSOLE_LINES)

    def on_mount(self) -> None:
        self.push_screen(ConnectScreen())

    def new_session(self, settings: ConnectionSettings) -> AuditSession:
        return AuditSession(settings, self.root, self._record_command, self.runs_dir)

    async def start_audit(self, session: AuditSession) -> None:
        """Take ownership of a connected session and open the audit screen."""
        await self.close_session()
        self.session = session
        self.console_lines.clear()
        await self.push_screen(AuditScreen(session))

    async def close_session(self) -> None:
        session, self.session = self.session, None
        if session is not None:
            try:
                await session.close()
            except Exception:  # noqa: BLE001 - a dead connection is already closed
                pass

    def _record_command(self, command: str, result: ExecutionResult) -> None:
        line = command_line(command, result)
        self.console_lines.append(line)
        for screen in self.screen_stack:
            if isinstance(screen, AuditScreen):
                screen.write_console(line)

    async def action_quit(self) -> None:
        await self.close_session()
        self.exit()
