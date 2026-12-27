import getpass
import os
from collections.abc import Callable, Iterable
from enum import StrEnum

from egida.core.models import PrivilegeLevel, PrivilegeMode
from egida.execution.base import EnvironmentExecutor, Executor
from egida.execution.local import LocalExecutor
from egida.privileges import doas
from egida.privileges.sudo import NONINTERACTIVE_PREFIX, SudoExecutor, is_refusal, requires_tty

SUDO_CHECK_TIMEOUT = 15.0


class AuthorizationStatus(StrEnum):
    NOT_REQUESTED = "not-requested"
    AVAILABLE = "available"
    AUTHORIZED = "authorized"
    DENIED = "denied"
    CANCELLED = "cancelled"
    UNAVAILABLE = "unavailable"


class AuthorizationMethod(StrEnum):
    NONE = "none"
    ROOT = "root"
    NONINTERACTIVE = "sudo-noninteractive"
    PASSWORD = "sudo-password"
    ALLOWLIST = "sudoers-allowlist"
    DOAS = "doas-noninteractive"


class PrivilegeManager:
    """Detect and authorize narrowly scoped sudo use for one audit session.

    All checks run on the audited host through ``executor``. ``target_uid`` is the UID
    discovered on that host; an unknown remote UID is treated as unprivileged.

    A sudo password is read once from the workstation terminal, validated with
    ``sudo -S -v`` over stdin, and dropped immediately when sudo can reuse its ticket.
    Otherwise (typical over SSH, where each channel is a new session) it is kept only in
    process memory until :meth:`close` and sent on stdin for each privileged command.
    It never appears in a command line, result, log, or report.

    A host with doas and no sudo (``tools`` from discovery) elevates with ``doas -n``
    only: OpenDoas reads passwords from a terminal, so EGIDA never asks for or sends one.
    """

    def __init__(
        self,
        mode: PrivilegeMode = PrivilegeMode.STANDARD_USER,
        executor: Executor | None = None,
        target_uid: int | None = None,
        *,
        target_label: str = "target",
        password_reader: Callable[[str], str] | None = None,
        tools: Iterable[str] = (),
        target_user: str | None = None,
    ) -> None:
        self.mode = mode
        available = set(tools)
        #: sudo when the host has it (or when discovery found neither); doas otherwise.
        self.elevator = "doas" if "doas" in available and "sudo" not in available else "sudo"
        self.target_user = target_user
        self.executor = executor or EnvironmentExecutor(LocalExecutor())
        self.target_uid = target_uid
        self.target_label = target_label
        self.status = AuthorizationStatus.NOT_REQUESTED
        self.method = AuthorizationMethod.NONE
        self.detail: str | None = None
        self._password_reader = password_reader
        self._password: str | None = None

    @property
    def effective_level(self) -> PrivilegeLevel:
        if self.target_uid is not None:
            return PrivilegeLevel.ROOT if self.target_uid == 0 else PrivilegeLevel.USER
        if self.executor.remote:
            return PrivilegeLevel.USER
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            return PrivilegeLevel.ROOT
        return PrivilegeLevel.USER

    @property
    def is_root(self) -> bool:
        return self.effective_level == PrivilegeLevel.ROOT

    @property
    def authorized(self) -> bool:
        return self.status == AuthorizationStatus.AUTHORIZED

    async def _check(self, command: str) -> bool:
        result = await self.executor.run(command, timeout=SUDO_CHECK_TIMEOUT)
        return result.return_code == 0

    async def sudo_available(self) -> bool:
        """True when sudo works without a password for every command (NOPASSWD: ALL)."""
        return await self._check("sudo -n -v")

    async def allowlist_available(self) -> bool:
        """True when at least one NOPASSWD sudoers entry exists for this user."""
        return await self._check("sudo -n -l")

    def requires_elevation(self, required: PrivilegeLevel) -> bool:
        if required in {PrivilegeLevel.NONE, PrivilegeLevel.USER}:
            return False
        return not self.is_root and not self.authorized

    def _set(
        self,
        status: AuthorizationStatus,
        method: AuthorizationMethod = AuthorizationMethod.NONE,
        detail: str | None = None,
    ) -> AuthorizationStatus:
        self.status, self.method, self.detail = status, method, detail
        return status

    async def authorize(self, *, prompt: bool = False) -> AuthorizationStatus:
        if self.mode == PrivilegeMode.STANDARD_USER:
            return self._set(AuthorizationStatus.DENIED, detail="standard-user mode never elevates")
        if self.is_root:
            return self._set(AuthorizationStatus.AUTHORIZED, AuthorizationMethod.ROOT)
        if self.elevator == "doas":
            return await self._authorize_doas()
        if self.mode == PrivilegeMode.RESTRICTED_ADMINISTRATOR:
            if await self.allowlist_available():
                return self._set(
                    AuthorizationStatus.AUTHORIZED,
                    AuthorizationMethod.ALLOWLIST,
                    "only commands in the sudoers allowlist are run",
                )
            return self._set(
                AuthorizationStatus.UNAVAILABLE,
                detail=(
                    "no NOPASSWD sudoers allowlist found; generate one with "
                    "'egida privileges sudoers'"
                ),
            )
        if await self.sudo_available():
            return self._set(AuthorizationStatus.AUTHORIZED, AuthorizationMethod.NONINTERACTIVE)
        if not prompt:
            return self._set(
                AuthorizationStatus.UNAVAILABLE,
                detail="sudo requires a password and prompting is disabled",
            )
        return await self._authorize_with_password()

    async def _authorize_doas(self) -> AuthorizationStatus:
        """Authorize ``doas -n``; a password is never asked for or sent."""
        hint = doas.NOPASS_HINT.format(user=self.target_user or "USER")
        if self.mode == PrivilegeMode.RESTRICTED_ADMINISTRATOR:
            return self._set(
                AuthorizationStatus.UNAVAILABLE,
                detail=(
                    "restricted-administrator mode needs a sudoers allowlist and this host "
                    f"has doas only; use sudo-on-demand and {hint}"
                ),
            )
        result = await self.executor.run("doas -n true", timeout=SUDO_CHECK_TIMEOUT)
        if result.return_code == 0:
            return self._set(
                AuthorizationStatus.AUTHORIZED,
                AuthorizationMethod.DOAS,
                "doas runs without a password (permit nopass); no password is used",
            )
        if result.timed_out or result.transport_error:
            return self._set(AuthorizationStatus.DENIED, detail="doas check did not complete")
        if doas.password_required(result.stderr):
            return self._set(
                AuthorizationStatus.UNAVAILABLE,
                detail=(
                    f"doas asks for its password on a terminal, which EGIDA never uses; {hint}"
                ),
            )
        return self._set(
            AuthorizationStatus.DENIED, detail=f"doas does not allow this user; {hint}"
        )

    async def doas_allows_any_command(self) -> bool:
        """True when doas.conf is not limited to some commands (apply mode needs that)."""
        return await self._check("doas -n -- /bin/sh -c true")

    async def _authorize_with_password(self) -> AuthorizationStatus:
        reader = self._password_reader or getpass.getpass
        try:
            password = reader(
                f"EGIDA sudo password for {self.target_label} "
                "(kept in memory for this audit only): "
            )
        except (KeyboardInterrupt, EOFError):
            return self._set(AuthorizationStatus.CANCELLED, detail="password prompt cancelled")
        if not password:
            return self._set(AuthorizationStatus.CANCELLED, detail="empty password")
        result = await self.executor.run(
            "sudo -S -p '' -v", timeout=SUDO_CHECK_TIMEOUT, stdin=f"{password}\n"
        )
        if result.timed_out or result.transport_error or result.return_code != 0:
            del password
            if requires_tty(result.stderr):
                return self._set(
                    AuthorizationStatus.UNAVAILABLE,
                    detail=(
                        "sudo requires a TTY (requiretty); add 'Defaults!EGIDA_AUDIT !requiretty' "
                        "or use the restricted-administrator allowlist"
                    ),
                )
            if result.timed_out or result.transport_error:
                return self._set(
                    AuthorizationStatus.DENIED, detail="sudo validation did not complete"
                )
            return self._set(
                AuthorizationStatus.DENIED,
                detail=(
                    "sudo rejected the password"
                    if is_refusal(result.stderr)
                    else "sudo validation failed"
                ),
            )
        if await self.sudo_available():
            del password
            return self._set(
                AuthorizationStatus.AUTHORIZED,
                AuthorizationMethod.NONINTERACTIVE,
                "sudo ticket reused; password discarded",
            )
        self._password = password
        del password
        return self._set(
            AuthorizationStatus.AUTHORIZED,
            AuthorizationMethod.PASSWORD,
            "password held in memory for this audit and sent on stdin",
        )

    def _credential(self) -> str | None:
        return self._password

    def privileged_executor(self, inner: Executor) -> Executor:
        """Executor for SUDO/ROOT rules; raises if authorization was not granted."""
        if not self.authorized:
            raise PermissionError("privileged audit was not authorized")
        if self.is_root:
            return inner
        if self.method == AuthorizationMethod.DOAS:
            return doas.DoasExecutor(inner)
        return SudoExecutor(inner, self._credential)

    def wrap(self, command: str) -> str:
        if not self.authorized:
            raise PermissionError("privileged audit was not authorized")
        if self.is_root:
            return command
        if self.method == AuthorizationMethod.DOAS:
            return doas.NONINTERACTIVE_PREFIX + command
        return NONINTERACTIVE_PREFIX + command

    def close(self) -> None:
        """Drop the session-only password reference and authorization state."""
        self._password = None
        self.status = AuthorizationStatus.NOT_REQUESTED
