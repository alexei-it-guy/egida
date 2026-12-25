"""TUI state that does not depend on Textual: connection settings, the audit session,
apply mode and the list of recent servers.

The TUI calls the same orchestrator and apply engine as the CLI, in process. Passwords and
key passphrases are passed straight to the connection or to one apply call and never
stored on these objects.
"""

import json
import os
from collections.abc import Callable
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from egida.core.exceptions import KeyPassphraseError, TargetConnectionError
from egida.core.files import make_private_dir
from egida.core.models import (
    AuditReport,
    AuditResult,
    AuditRule,
    AuditTarget,
    InventoryTarget,
    PrivilegeMode,
    TargetFacts,
    TargetKind,
)
from egida.core.orchestrator import connect, run_audit
from egida.core.scoring import compute_score
from egida.execution.base import (
    ENVIRONMENT_PREFIX,
    EnvironmentExecutor,
    ExecutionResult,
    Executor,
    run_with,
)
from egida.execution.ssh import (
    DEFAULT_KNOWN_HOSTS,
    enroll_unknown_host_keys,
    key_is_encrypted,
    load_client_key,
    parse_proxy_jump,
)
from egida.platform.discovery import discover
from egida.remediation.artifacts import (
    RunRecorder,
    check_record_dir,
    load_manifest,
    run_directory,
)
from egida.remediation.lockout import DEFAULT_WATCHDOG_SECONDS
from egida.remediation.models import ApplyRun, ChangeStatus, PlannedChange
from egida.remediation.session import ApplySession, Login, remediate, undo
from egida.rules.catalogue import select_rules

AuthMethod = Literal["key", "agent", "password"]
CommandListener = Callable[[str, ExecutionResult], None]

AUTH_LABEL: dict[AuthMethod, str] = {
    "key": "clave privada",
    "agent": "agente SSH",
    "password": "contraseña",
}
MAX_RECENT_SERVERS = 20
#: Same place as ``egida apply ssh``: manifest.json, CHANGES.md, rollback.sh, backups.
DEFAULT_RUNS_DIR = DEFAULT_KNOWN_HOSTS.parent / "runs"

__all__ = [
    "ApplyCredentials",
    "AuditSession",
    "RecordedRun",
    "ConnectionSettings",
    "ConsoleExecutor",
    "RecentServer",
    "RecentStore",
    "check_key_passphrase",
    "enroll_unknown_host_keys",
    "parse_settings",
]


@dataclass(frozen=True)
class ConnectionSettings:
    """Everything needed to open a target, except the password."""

    local: bool = False
    host: str = "localhost"
    user: str = ""
    port: int = 22
    auth: AuthMethod = "key"
    key_filename: str | None = None
    proxy_jump: str | None = None
    known_hosts: str = str(DEFAULT_KNOWN_HOSTS)
    timeout: float = 10.0
    privilege_mode: PrivilegeMode = PrivilegeMode.STANDARD_USER
    authorize: bool = False
    profile: str = "recommended"

    @property
    def allow_agent(self) -> bool:
        return self.auth == "agent"

    @property
    def label(self) -> str:
        if self.local:
            return "localhost"
        port = f":{self.port}" if self.port != 22 else ""
        return f"{self.user}@{self.host}{port}"

    def target(self) -> AuditTarget:
        if self.local:
            return AuditTarget(kind=TargetKind.LOCAL)
        return AuditTarget(
            kind=TargetKind.SSH,
            host=self.host,
            user=self.user,
            port=self.port,
            known_hosts=self.known_hosts,
            key_filename=self.key_filename if self.auth == "key" else None,
            timeout=self.timeout,
            proxy_jump=self.proxy_jump,
        )

    def with_profile(self, profile: str) -> "ConnectionSettings":
        return replace(self, profile=profile)


def parse_settings(
    *,
    host: str,
    port: str,
    user: str,
    auth: AuthMethod,
    key_filename: str,
    proxy_jump: str,
    privilege_mode: PrivilegeMode,
    authorize: bool,
    profile: str,
    has_password: bool,
) -> ConnectionSettings:
    """Validate the connection form; raises ValueError with a message for the user."""
    host, user = host.strip(), user.strip()
    if not host:
        raise ValueError("Indica el host o la IP del servidor.")
    if not user:
        raise ValueError("Indica el usuario SSH.")
    if any(char.isspace() for char in host + user) or "@" in host:
        raise ValueError("El host y el usuario no pueden contener espacios ni '@'.")
    try:
        port_number = int(port.strip() or "22")
    except ValueError as exc:
        raise ValueError("El puerto debe ser un número.") from exc
    if not 1 <= port_number <= 65535:
        raise ValueError("El puerto debe estar entre 1 y 65535.")
    key = key_filename.strip()
    if auth == "key":
        if not key:
            raise ValueError("Indica el fichero de la clave privada o elige otra autenticación.")
        key_path = Path(key).expanduser()
        if not key_path.is_file():
            raise ValueError(f"No existe el fichero de clave {key_path}.")
        key = str(key_path)
    if auth == "password" and not has_password:
        raise ValueError("Escribe la contraseña SSH o elige otra autenticación.")
    jump = proxy_jump.strip() or None
    if jump is not None:
        try:
            parse_proxy_jump(jump)
        except ValueError as exc:
            raise ValueError("El jump host debe tener la forma usuario@host[:puerto].") from exc
    return ConnectionSettings(
        host=host,
        user=user,
        port=port_number,
        auth=auth,
        key_filename=key if auth == "key" else None,
        proxy_jump=jump,
        privilege_mode=privilege_mode,
        authorize=authorize and privilege_mode != PrivilegeMode.STANDARD_USER,
        profile=profile,
    )


def check_key_passphrase(path: str, passphrase: str | None) -> str | None:
    """The passphrase to use for ``path``: None if the key is not encrypted.

    Checked here, by decrypting the local file, before anything reaches a server; raises
    ValueError with a message for the user when it is missing or wrong.
    """
    try:
        if not key_is_encrypted(path):
            return None
        load_client_key(path, passphrase or None)
    except KeyPassphraseError as exc:
        if exc.needed:
            raise ValueError(f"La clave {path} está cifrada: escribe su passphrase.") from None
        raise ValueError(f"La passphrase de la clave {path} no es correcta.") from None
    except TargetConnectionError as exc:
        raise ValueError(f"No se puede usar la clave: {exc}") from None
    return passphrase


def _encrypted(path: str | None) -> bool:
    try:
        return path is not None and key_is_encrypted(path)
    except TargetConnectionError:
        # Unreadable now: the new-connection test will fail and the change roll back.
        return False


@dataclass(frozen=True)
class RecordedRun:
    """An apply run recorded on this workstation, as the undo list shows it."""

    manifest: Path
    run: ApplyRun

    @property
    def applied(self) -> int:
        return len(self.run.applied)


@dataclass(frozen=True)
class ApplyCredentials:
    """Secrets for one plan-and-apply flow; held by the caller, never by the session."""

    sudo_password: str | None = field(default=None, repr=False)
    #: For the anti-lockout new-connection test when the login uses a password.
    ssh_password: str | None = field(default=None, repr=False)
    #: For the same test when the login uses an encrypted key.
    key_passphrase: str | None = field(default=None, repr=False)


def plan_signature(plan: list[PlannedChange]) -> list[tuple[str, str, str, str]]:
    """What the user approved: each change, its status, target and diff."""
    return [(c.rule_id, c.status.value, c.target, c.diff) for c in plan]


def display_command(command: str) -> str:
    """The command as the user should read it, without the fixed locale/PATH prefix."""
    return command.removeprefix(ENVIRONMENT_PREFIX + " ")


class ConsoleExecutor(Executor):
    """Report every command and its outcome to the TUI console.

    Only the command line and exit status are reported: output can hold sensitive
    evidence and stdin can hold a sudo password, so neither is ever passed on.
    """

    def __init__(self, inner: Executor, listener: CommandListener) -> None:
        self.inner = inner
        self.listener = listener
        self.remote = inner.remote
        self.host_key_fingerprint = inner.host_key_fingerprint

    async def run(
        self, command: str, *, timeout: float = 10.0, stdin: str | None = None
    ) -> ExecutionResult:
        result = await run_with(self.inner, command, timeout, stdin)
        self.listener(display_command(command), result)
        return result

    async def close(self) -> None:
        await self.inner.close()


class AuditSession:
    """One open connection, reused for discovery, audits and re-audits."""

    def __init__(
        self,
        settings: ConnectionSettings,
        root: Path,
        listener: CommandListener,
        runs_dir: Path = DEFAULT_RUNS_DIR,
    ) -> None:
        self.settings = settings
        self.root = root
        self.listener = listener
        self.runs_dir = runs_dir
        self.executor: Executor | None = None
        self.facts: TargetFacts | None = None
        self.report: AuditReport | None = None
        self.rules: list[AuditRule] = []
        #: The last apply run of this session and where it was recorded.
        self.last_run: ApplyRun | None = None
        self.last_run_dir: Path | None = None

    @property
    def connected(self) -> bool:
        return self.executor is not None

    async def open(self, password: str | None = None, passphrase: str | None = None) -> None:
        raw = await connect(
            self.settings.target(),
            allow_agent=self.settings.allow_agent,
            password=password,
            passphrase=passphrase,
        )
        self.executor = ConsoleExecutor(raw, self.listener)

    async def explore(self) -> TargetFacts:
        self.facts = await discover(EnvironmentExecutor(self._executor()))
        return self.facts

    async def audit(self) -> AuditReport:
        """Run the selected profile; discovery is reused when :meth:`explore` ran first."""
        self.rules = select_rules(self.root, self.settings.profile)
        self.report = await run_audit(
            self.settings.target(),
            self.rules,
            self._executor(),
            privilege_mode=self.settings.privilege_mode,
            authorize=self.settings.authorize,
            prompt=False,
            facts=self.facts,
        )
        return self.report

    @property
    def score(self) -> int | None:
        if self.report is None:
            return None
        return compute_score(self.rules, self.report.results)

    def result_for(self, rule_id: str) -> AuditResult | None:
        if self.report is None:
            return None
        return next((item for item in self.report.results if item.rule_id == rule_id), None)

    def needs_ssh_password(self, rules: list[AuditRule]) -> bool:
        """The anti-lockout test logs in again: with a password login it needs it."""
        return self.settings.auth == "password" and any(
            rule.flags.get("affects_ssh") for rule in rules
        )

    def needs_key_passphrase(self, rules: list[AuditRule]) -> bool:
        """The same test with an encrypted key needs its passphrase."""
        return self._key_encrypted() and any(rule.flags.get("affects_ssh") for rule in rules)

    def undo_needs_key_passphrase(self, run: ApplyRun) -> bool:
        return self._key_encrypted() and any(c.affects_ssh for c in run.applied)

    def _key_encrypted(self) -> bool:
        return self.settings.auth == "key" and _encrypted(self.settings.key_filename)

    def login(self, credentials: ApplyCredentials) -> Login:
        """The anti-lockout new-connection test: same target, same credentials."""
        if self.settings.local:
            return Login(watchdog_seconds=DEFAULT_WATCHDOG_SECONDS)
        target, settings = self.settings.target(), self.settings
        password = credentials.ssh_password
        passphrase = credentials.key_passphrase

        async def reconnect() -> str | None:
            try:
                probe = await connect(
                    target,
                    allow_agent=settings.allow_agent,
                    password=password,
                    passphrase=passphrase,
                )
            except Exception as exc:  # noqa: BLE001 - any failure to log in again counts
                return str(exc) or type(exc).__name__
            try:
                result = await probe.run("id -u", timeout=target.timeout)
                if result.return_code != 0:
                    return result.transport_error or f"id -u exited with {result.return_code}"
                return None
            finally:
                await probe.close()

        return Login(reconnect=reconnect, user=settings.user, auth=settings.auth)

    @property
    def run_host(self) -> str:
        """The host name apply runs are recorded under."""
        return self.settings.label if self.settings.local else self.settings.host

    def recorded_runs(self) -> list[RecordedRun]:
        """Runs recorded for this host, newest first; unreadable manifests are skipped."""
        folder = run_directory(self.runs_dir, self.run_host, "x").parent
        runs: list[RecordedRun] = []
        for manifest in folder.glob("*/manifest.json"):
            try:
                run = load_manifest(manifest)
            except (OSError, ValueError):
                continue
            if run.host == self.run_host and not run.dry_run:
                runs.append(RecordedRun(manifest, run))
        return sorted(runs, key=lambda item: item.run.started_at, reverse=True)

    def undo_needs_ssh_password(self, run: ApplyRun) -> bool:
        return self.settings.auth == "password" and any(c.affects_ssh for c in run.applied)

    async def undo(self, recorded: RecordedRun, credentials: ApplyCredentials) -> ApplyRun:
        """Undo a recorded run, newest change first, and update its record.

        A RunRecordError raised after the undo carries the undone run.
        """
        # The record must be updatable, or it would no longer match the server.
        check_record_dir(recorded.manifest.parent)
        acted = {change.index for change in recorded.run.applied}
        password = credentials.sudo_password
        undone = await undo(
            self._executor(),
            recorded.run,
            prompt=True,
            password_reader=lambda _prompt: password or "",
            login=self.login(credentials),
        )
        RunRecorder(recorded.manifest.parent).record_undo(undone, acted)
        return undone

    async def plan(self, rules: list[AuditRule], credentials: ApplyCredentials) -> ApplySession:
        """Re-check ``rules`` with full sudo and plan their fixes; changes nothing."""
        return await self._remediate(rules, credentials, apply=False, approved=None)

    async def apply(
        self,
        rules: list[AuditRule],
        approved: list[PlannedChange],
        credentials: ApplyCredentials,
    ) -> ApplySession:
        """Plan again and apply only if the plan is still the one the user approved.

        ``run`` is None when the host changed in between; ``plan`` then holds the new plan.
        """
        session = await self._remediate(rules, credentials, apply=True, approved=approved)
        if session.run is not None:
            self.last_run = session.run
        return session

    def check_record_dir(self) -> None:
        """Raise RunRecordError now if an apply could not record its run for this host."""
        check_record_dir(run_directory(self.runs_dir, self.run_host, "x").parent)

    async def _remediate(
        self,
        rules: list[AuditRule],
        credentials: ApplyCredentials,
        *,
        apply: bool,
        approved: list[PlannedChange] | None,
    ) -> ApplySession:
        recorders: list[RunRecorder] = []
        host = self.run_host

        def confirm(plan: list[PlannedChange]) -> bool:
            ready = any(change.status == ChangeStatus.READY for change in plan)
            return (
                ready and approved is not None and plan_signature(plan) == plan_signature(approved)
            )

        def record(run: ApplyRun, files: dict[str, str]) -> None:
            if not recorders:
                recorders.append(RunRecorder(run_directory(self.runs_dir, run.host, run.run_id)))
                self.last_run_dir = recorders[0].directory
            recorders[0].record(run, files)

        password = credentials.sudo_password
        return await remediate(
            self._executor(),
            rules,
            host=host,
            apply=apply,
            prompt=True,
            confirm=confirm,
            recorder=record,
            password_reader=lambda _prompt: password or "",
            login=self.login(credentials),
        )

    async def close(self) -> None:
        executor, self.executor = self.executor, None
        if executor is not None:
            await executor.close()

    def _executor(self) -> Executor:
        if self.executor is None:
            raise RuntimeError("the session is not connected")
        return self.executor


@dataclass
class RecentServer:
    """A server shown in the connection screen; never holds credentials or key paths."""

    host: str
    user: str
    port: int = 22
    name: str = ""
    os: str = ""
    proxy_jump: str | None = None
    last_audit: str | None = None
    score: int | None = None
    source: Literal["recent", "inventory"] = field(default="recent", compare=False)

    @property
    def key(self) -> str:
        return f"{self.user}@{self.host}:{self.port}"

    @classmethod
    def from_inventory(cls, item: InventoryTarget) -> "RecentServer":
        return cls(
            host=item.host,
            user=item.user,
            port=item.port,
            proxy_jump=item.proxy_jump,
            source="inventory",
        )


def recent_from_session(session: AuditSession) -> RecentServer | None:
    settings, report = session.settings, session.report
    if settings.local or report is None:
        return None
    facts = report.target_facts
    return RecentServer(
        host=settings.host,
        user=settings.user,
        port=settings.port,
        name=(facts.hostname if facts else None) or settings.host,
        os=report.distribution or "",
        proxy_jump=settings.proxy_jump,
        last_audit=report.finished_at.isoformat(),
        score=session.score,
    )


class RecentStore:
    """Recently audited servers, kept next to EGIDA's known_hosts store.

    ``path=None`` keeps the list in memory only. A missing or unreadable file is treated
    as an empty list: the history is a convenience, never a reason to stop.
    """

    def __init__(self, path: Path | None) -> None:
        self.path = path
        self._memory: list[RecentServer] = []

    def load(self) -> list[RecentServer]:
        if self.path is None:
            return list(self._memory)
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        servers: list[RecentServer] = []
        if isinstance(raw, list):
            for item in raw:
                try:
                    servers.append(
                        RecentServer(
                            host=str(item["host"]),
                            user=str(item["user"]),
                            port=int(item.get("port", 22)),
                            name=str(item.get("name") or ""),
                            os=str(item.get("os") or ""),
                            proxy_jump=item.get("proxy_jump") or None,
                            last_audit=item.get("last_audit") or None,
                            score=item.get("score"),
                        )
                    )
                except (KeyError, TypeError, ValueError):
                    continue
        return servers[:MAX_RECENT_SERVERS]

    def record(self, server: RecentServer) -> None:
        servers = [item for item in self.load() if item.key != server.key]
        servers.insert(0, server)
        servers = servers[:MAX_RECENT_SERVERS]
        if self.path is None:
            self._memory = servers
            return
        payload = [
            {key: value for key, value in asdict(item).items() if key != "source"}
            for item in servers
        ]
        try:
            make_private_dir(self.path.parent)
            temporary = self.path.with_suffix(".tmp")
            descriptor = os.open(temporary, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2)
            os.replace(temporary, self.path)
        except OSError:
            return


DEFAULT_RECENT_SERVERS = DEFAULT_KNOWN_HOSTS.parent / "recent-servers.json"


def relative_age(timestamp: str | None, now: datetime | None = None) -> str:
    if not timestamp:
        return "—"
    try:
        moment = datetime.fromisoformat(timestamp)
    except ValueError:
        return "—"
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    seconds = ((now or datetime.now(UTC)) - moment).total_seconds()
    if seconds < 3600:
        return "hace un momento" if seconds < 120 else f"hace {int(seconds // 60)} min"
    if seconds < 86400:
        hours = int(seconds // 3600)
        return f"hace {hours} h"
    days = int(seconds // 86400)
    return "hace 1 día" if days == 1 else f"hace {days} días"
