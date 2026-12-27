"""SSH execution through AsyncSSH.

One connection carries every command of an audit; AsyncSSH opens a new channel per
command, so several commands can run at once over the same session.
"""

import os
import sys
import warnings
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

with warnings.catch_warnings():
    # cryptography warns about DSA support at import time; EGIDA never offers DSA keys.
    warnings.simplefilter("ignore")
    import asyncssh

from egida.core.exceptions import (
    HostKeyValidationError,
    KeyPassphraseError,
    TargetConnectionError,
)
from egida.core.files import make_private_dir
from egida.execution.base import ExecutionResult, Executor


def _application_data_dir(system: str, home: Path, environment: Mapping[str, str]) -> Path:
    if system == "win32":
        local_app_data = Path(environment.get("LOCALAPPDATA") or "")
        if not local_app_data.is_absolute():
            local_app_data = home / "AppData" / "Local"
        return local_app_data / "EGIDA"
    if system == "darwin":
        return home / "Library" / "Application Support" / "EGIDA"
    xdg_data_home = Path(environment.get("XDG_DATA_HOME") or "")
    if not xdg_data_home.is_absolute():
        xdg_data_home = home / ".local" / "share"
    return xdg_data_home / "egida"


DEFAULT_KNOWN_HOSTS = _application_data_dir(sys.platform, Path.home(), os.environ) / "known_hosts"
KEEPALIVE_SECONDS = 30

Connector = Callable[..., Awaitable[Any]]
HostKeyState = Literal["trusted", "managed", "unknown", "changed", "revoked"]


@dataclass(frozen=True)
class HostKeyProbe:
    host: str
    address: str
    port: int
    key: Any

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.key)


class _HostKeyProbeClient(asyncssh.SSHClient):
    def __init__(self) -> None:
        self.host = ""
        self.address = ""
        self.key: Any | None = None

    def validate_host_public_key(self, host: str, addr: str, _port: int, key: Any) -> bool:
        self.host = host
        self.address = addr
        self.key = key
        return False


def split_host_port(value: str) -> tuple[str, int | None]:
    """Split ``HOST``, ``HOST:PORT``, ``[IPV6]`` or ``[IPV6]:PORT``; a bare IPv6 has no port.

    Raises ValueError for an empty or malformed host, or a port outside 1-65535.
    """
    port_text: str | None
    if value.startswith("["):
        host, bracket, rest = value[1:].partition("]")
        if not bracket or not host or (rest and not rest.startswith(":")):
            raise ValueError(f"{value!r} is not a valid [IPV6]:PORT address")
        port_text = rest[1:] if rest else None
    elif value.count(":") == 1:
        host, _, port_text = value.partition(":")
    else:
        host, port_text = value, None
    if not host or any(char.isspace() or char in "[]/@" for char in host):
        raise ValueError(f"{value!r} is not a valid host")
    if port_text is None:
        return host, None
    if not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
        raise ValueError(f"the port in {value!r} must be a number between 1 and 65535")
    return host, int(port_text)


def parse_proxy_jump(value: str) -> tuple[str, str, int]:
    """Parse one USER@HOST[:PORT] jump target without invoking a shell."""
    user, _, host_port = value.rpartition("@")
    if not user or not host_port:
        raise ValueError("proxy_jump must use USER@HOST[:PORT] syntax")
    try:
        host, port = split_host_port(host_port)
    except ValueError as exc:
        raise ValueError(f"proxy_jump: {exc}") from None
    return user, host, 22 if port is None else port


def fingerprint(key: Any) -> str:
    """``<algorithm> SHA256:<digest>``, the format recorded in reports."""
    return f"{key.get_algorithm()} {key.get_fingerprint('sha256')}"


def validate_known_hosts(path: str) -> None:
    """Reject an unreadable or corrupt known_hosts file instead of silently skipping lines.

    AsyncSSH ignores lines it cannot parse, which could hide a damaged trust store.
    """
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise HostKeyValidationError(
            f"known_hosts file {path} could not be read: {type(exc).__name__}"
        ) from exc
    for number, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        if fields[0].startswith("@"):
            fields = fields[1:]
        if len(fields) < 3:
            raise HostKeyValidationError(
                f"known_hosts file {path} could not be read: malformed line {number}"
            )
        try:
            asyncssh.import_public_key(f"{fields[1]} {fields[2]}")
        except (asyncssh.KeyImportError, ValueError) as exc:
            raise HostKeyValidationError(
                f"known_hosts file {path} could not be read: invalid key on line {number}"
            ) from exc


def _ensure_default_known_hosts(path: Path) -> None:
    if path != DEFAULT_KNOWN_HOSTS or path.exists():
        return
    try:
        make_private_dir(path.parent)
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(descriptor)
    except FileExistsError:
        return
    except OSError as exc:
        raise HostKeyValidationError(
            f"could not create EGIDA's known_hosts file {path}: {type(exc).__name__}"
        ) from exc


def stored_host_key_algorithms(known_hosts: str | None, host: str, port: int) -> list[str]:
    """Signature algorithms of the plain keys known_hosts trusts for ``host``:``port``.

    A server usually has several host keys (Ed25519, ECDSA, RSA). Asking only for the
    stored types makes it present the stored key, as a real connection does; otherwise
    a probe could fetch another of its keys and take it for a changed one. Empty when
    nothing is stored or trust comes from a CA, so the probe asks for any type.
    """
    if not known_hosts or not Path(known_hosts).is_file():
        return []
    try:
        known = asyncssh.read_known_hosts(known_hosts)
    except (OSError, ValueError):
        return []
    trusted, ca_keys, _revoked, x509, _revoked_certs, subjects, _ = known.match(host, "", port)
    if ca_keys or x509 or subjects:
        return []
    algorithms: list[str] = []
    for key in trusted:
        for algorithm in key.sig_algorithms:
            name = algorithm.decode("ascii")
            if name not in algorithms:
                algorithms.append(name)
    return algorithms


async def probe_host_key(
    host: str,
    port: int,
    timeout: float,
    *,
    tunnel: Any | None = None,
    known_hosts: str | None = None,
) -> HostKeyProbe:
    """Fetch a server key without offering credentials or accepting the key.

    With ``known_hosts``, ask only for the key types stored for the host (see
    :func:`stored_host_key_algorithms`).
    """
    client = _HostKeyProbeClient()
    algorithms = stored_host_key_algorithms(known_hosts, host, port)
    options: dict[str, Any] = {
        "username": "egida-host-key-probe",
        "port": port,
        # An empty but present list: asyncssh reads an empty value ([] or b"") as "not
        # set" and falls back to ~/.ssh/known_hosts, trusting OpenSSH's keys.
        "known_hosts": asyncssh.import_known_hosts(""),
        "client_factory": lambda: client,
        "client_keys": [],
        "agent_path": None,
        "password_auth": False,
        "public_key_auth": False,
        "kbdint_auth": False,
        "connect_timeout": timeout,
        "login_timeout": timeout,
        "config": [],
    }
    if tunnel is not None:
        options["tunnel"] = tunnel
    if algorithms:
        options["server_host_key_algs"] = algorithms
    try:
        await asyncssh.connect(host, **options)
    except asyncssh.HostKeyNotVerifiable as exc:
        if client.key is None:
            raise HostKeyValidationError(f"could not retrieve the host key for {host}") from exc
        return HostKeyProbe(host, client.address, port, client.key)
    except asyncssh.KeyExchangeFailed as exc:
        if algorithms:
            raise HostKeyValidationError(
                f"host key for {host} does not match known_hosts: the server no longer "
                "offers the stored key type; verify it before changing the stored key"
            ) from exc
        raise _translate(exc, "egida-host-key-probe", host, port) from exc
    except (asyncssh.Error, OSError, TimeoutError) as exc:
        raise _translate(exc, "egida-host-key-probe", host, port) from exc
    raise HostKeyValidationError(f"host key probe unexpectedly accepted {host}")


def host_key_state(probe: HostKeyProbe, known_hosts_path: str) -> HostKeyState:
    """Classify a key against known_hosts without weakening its trust policy."""
    path = Path(known_hosts_path)
    if path.exists():
        validate_known_hosts(known_hosts_path)
        known_hosts = asyncssh.read_known_hosts(known_hosts_path)
    else:
        known_hosts = asyncssh.read_known_hosts([])

    (
        trusted_keys,
        ca_keys,
        revoked_keys,
        x509_certs,
        revoked_certs,
        x509_subjects,
        revoked_subjects,
    ) = known_hosts.match(probe.host, probe.address, probe.port)
    key_data = probe.key.export_public_key()
    if any(key.export_public_key() == key_data for key in revoked_keys):
        return "revoked"
    if any(key.export_public_key() == key_data for key in trusted_keys):
        return "trusted"
    if revoked_keys or revoked_certs or revoked_subjects:
        return "revoked"
    if trusted_keys:
        return "changed"
    if ca_keys or x509_certs or x509_subjects:
        return "managed"
    return "unknown"


def save_host_key(probe: HostKeyProbe, known_hosts_path: str) -> None:
    """Append a user-approved host key, refusing to replace any existing trust entry."""
    state = host_key_state(probe, known_hosts_path)
    if state in {"trusted", "managed"}:
        return
    if state != "unknown":
        raise HostKeyValidationError(
            f"host key for {probe.host} does not match known_hosts; refusing to replace it"
        )

    path = Path(known_hosts_path)
    try:
        make_private_dir(path.parent)
        existing = path.read_text(encoding="utf-8") if path.exists() else ""
        host_pattern = probe.host if probe.port == 22 else f"[{probe.host}]:{probe.port}"
        key_line = probe.key.export_public_key().decode("ascii").strip()
        separator = "" if not existing or existing.endswith(("\n", "\r")) else "\n"
        descriptor = os.open(path, os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
        with os.fdopen(descriptor, "a", encoding="utf-8") as known_hosts:
            known_hosts.write(f"{separator}{host_pattern} {key_line}\n")
            known_hosts.flush()
            os.fsync(known_hosts.fileno())
    except (OSError, UnicodeDecodeError) as exc:
        raise HostKeyValidationError(
            f"could not save the host key to {known_hosts_path}: {type(exc).__name__}"
        ) from exc


async def enroll_unknown_host_keys(
    *,
    host: str,
    port: int,
    known_hosts: str,
    timeout: float,
    confirm: Callable[[HostKeyProbe], Awaitable[bool]],
    key_filename: str | None = None,
    allow_agent: bool = True,
    proxy_jump: str | None = None,
    passphrase: str | None = None,
) -> bool:
    """Prompt for unknown target/jump keys before any target credentials are sent."""

    async def enroll(probe: HostKeyProbe) -> bool:
        state = host_key_state(probe, known_hosts)
        if state in {"trusted", "managed"}:
            return True
        if state == "changed":
            raise HostKeyValidationError(
                f"host key for {probe.host} does not match known_hosts; "
                "verify it before changing the stored key"
            )
        if state == "revoked":
            raise HostKeyValidationError(f"host key for {probe.host} is revoked")
        if not await confirm(probe):
            return False
        save_host_key(probe, known_hosts)
        return True

    jump_connection: Any | None = None
    if proxy_jump:
        try:
            jump_user, jump_host, jump_port = parse_proxy_jump(proxy_jump)
        except ValueError as exc:
            raise HostKeyValidationError(str(exc)) from exc

        jump_probe = await probe_host_key(jump_host, jump_port, timeout, known_hosts=known_hosts)
        if not await enroll(jump_probe):
            return False
        keys = await ClientKeys.gather(key_filename, passphrase, allow_agent)
        try:
            keys.require(f"the jump host {proxy_jump}")
            jump_connection = await asyncssh.connect(
                jump_host,
                **_connection_options(
                    user=jump_user,
                    port=jump_port,
                    known_hosts=known_hosts,
                    keys=keys,
                    password=None,
                    timeout=timeout,
                ),
            )
        except (asyncssh.Error, OSError, TimeoutError) as exc:
            raise _translate(exc, jump_user, jump_host, jump_port, " (jump host)") from exc
        finally:
            keys.close()

    try:
        target_probe = await probe_host_key(
            host, port, timeout, tunnel=jump_connection, known_hosts=known_hosts
        )
        return await enroll(target_probe)
    finally:
        if jump_connection is not None:
            jump_connection.close()
            await jump_connection.wait_closed()


_PASSPHRASE_NEEDED = "Passphrase must be specified"


def key_is_encrypted(path: str) -> bool:
    """Whether the private key at ``path`` needs a passphrase. Reads only the local file.

    Raises TargetConnectionError when it cannot be read or is not a private key.
    """
    try:
        asyncssh.load_keypairs([path])
    except OSError as exc:
        raise TargetConnectionError(_unreadable(path, exc)) from None
    except asyncssh.KeyImportError as exc:
        if _PASSPHRASE_NEEDED in str(exc):
            return True
        raise TargetConnectionError(_not_a_key(path, exc)) from None
    except asyncssh.KeyEncryptionError:
        return True
    return False


def load_client_key(path: str, passphrase: str | None = None) -> list[Any]:
    """The key pair in ``path`` (with its ``-cert.pub``, if any), decrypted locally.

    The decrypted key, never the passphrase, is what goes to AsyncSSH. A missing or wrong
    passphrase raises KeyPassphraseError before anything is sent to a server.
    """
    try:
        return list(asyncssh.load_keypairs([path], passphrase))
    except OSError as exc:
        raise TargetConnectionError(_unreadable(path, exc)) from None
    except (asyncssh.KeyImportError, asyncssh.KeyEncryptionError) as exc:
        if "requires bcrypt" in str(exc):
            raise TargetConnectionError(
                f"the key {path} is an encrypted OpenSSH key, which needs the bcrypt "
                "package: reinstall EGIDA with its dependencies"
            ) from None
        if not key_is_encrypted(path):
            raise TargetConnectionError(_not_a_key(path, exc)) from None
        raise KeyPassphraseError(path, needed=passphrase is None) from None


def _unreadable(path: str, exc: OSError) -> str:
    return f"could not read the key {path}: {exc.strerror or type(exc).__name__}"


def _not_a_key(path: str, exc: Exception) -> str:
    return f"{path} is not a private key EGIDA can read ({exc})"


#: The unencrypted keys OpenSSH would try, offered only with the agent and without --key.
DEFAULT_KEY_NAMES = ("id_ed25519", "id_ecdsa", "id_rsa")


def default_client_keys(ssh_dir: Path | None = None) -> list[Any]:
    """``~/.ssh/id_ed25519``, ``id_ecdsa`` and ``id_rsa`` that exist and are not encrypted."""
    directory = ssh_dir or Path.home() / ".ssh"
    keys: list[Any] = []
    for name in DEFAULT_KEY_NAMES:
        path = directory / name
        if not path.is_file():
            continue
        try:
            keys.extend(asyncssh.load_keypairs([path], ignore_encrypted=True))
        except (OSError, ValueError):
            continue  # unreadable or not a key: OpenSSH skips it as well
    return keys


async def _agent_keys() -> tuple[Any | None, list[Any]]:
    """The running agent and its keys, or ``(None, [])`` when none answers.

    AsyncSSH finds it as OpenSSH does: ``SSH_AUTH_SOCK``; on Windows without it, Pageant
    or the OpenSSH Authentication Agent's pipe.
    """
    try:
        agent = await asyncssh.connect_agent()
    except (OSError, ValueError):
        return None, []
    try:
        return agent, list(await agent.get_keys())
    except ValueError:
        agent.close()
        return None, []


@dataclass
class ClientKeys:
    """The keys EGIDA offers, in order: the --key file, the agent's, the default files.

    AsyncSSH never chooses keys itself (it would read the agent and ``~/.ssh`` in every
    mode, and on Windows an empty agent path means "the default agent", so ``--no-agent``
    could not turn it off). Close it once the logins are done: agent keys sign through it.
    """

    keys: list[Any]
    agent: Any | None = None
    allow_agent: bool = False

    @classmethod
    async def gather(
        cls, key_filename: str | None, passphrase: str | None, allow_agent: bool
    ) -> "ClientKeys":
        keys = load_client_key(key_filename, passphrase) if key_filename else []
        agent = None
        if allow_agent:
            agent, agent_keys = await _agent_keys()
            keys += agent_keys
            if not key_filename:
                keys += default_client_keys()
        return cls(keys, agent, allow_agent)

    def require(self, what: str) -> None:
        """Fail before connecting when there is nothing to log in to ``what`` with."""
        if self.keys:
            return
        if self.allow_agent:
            raise TargetConnectionError(
                f"no SSH key to log in to {what}: no SSH agent answered, or it holds no "
                "keys, and there is no unencrypted ~/.ssh/id_ed25519, id_ecdsa or id_rsa. "
                "Start an agent (Windows: the OpenSSH Authentication Agent service or "
                "Pageant; elsewhere ssh-agent and SSH_AUTH_SOCK) and add a key with "
                "ssh-add, or choose a key file"
            )
        raise TargetConnectionError(
            f"no SSH key to log in to {what}: choose a key file, or allow the SSH agent"
        )

    def close(self) -> None:
        if self.agent is not None:
            self.agent.close()
            self.agent = None


class _KeyClient(asyncssh.SSHClient):
    """Hands AsyncSSH the keys EGIDA chose, once; then public-key auth is over."""

    def __init__(self, keys: list[Any]) -> None:
        self._keys = list(keys)

    def public_key_auth_requested(self) -> list[Any] | None:
        keys, self._keys = self._keys, []
        return keys or None


def _connection_options(
    *,
    user: str,
    port: int,
    known_hosts: str,
    keys: ClientKeys,
    password: str | None,
    timeout: float,
) -> dict[str, Any]:
    options: dict[str, Any] = {
        "username": user,
        "port": port,
        "known_hosts": known_hosts,
        "connect_timeout": timeout,
        "login_timeout": timeout,
        "keepalive_interval": KEEPALIVE_SECONDS,
        "agent_forwarding": False,
        # ~/.ssh/config import is an explicit, later feature; keep connections predictable.
        "config": [],
        # None, not []: AsyncSSH then reads neither ~/.ssh nor any agent (an empty list
        # still loads the default keys and the agent). The keys come from _KeyClient.
        "client_keys": None,
        "client_factory": lambda: _KeyClient(keys.keys),
    }
    if password is not None:
        options["password"] = password
    return options


def _stored_key_state(
    known_hosts: str, host: str, port: int
) -> Literal["none", "stored", "revoked"]:
    """Whether known_hosts holds any key for ``host``:``port``, without the server's key."""
    try:
        known = asyncssh.read_known_hosts(known_hosts)
    except (OSError, ValueError):
        return "stored"  # unreadable: never suggest that adding a key is harmless
    trusted, ca_keys, revoked, x509, revoked_certs, subjects, revoked_subjects = known.match(
        host, "", port
    )
    if revoked or revoked_certs or revoked_subjects:
        return "revoked"
    return "stored" if trusted or ca_keys or x509 or subjects else "none"


def _host_key_error(user: str, host: str, port: int, via: str, known_hosts: str) -> Exception:
    state = _stored_key_state(known_hosts, host, port)
    if state == "revoked":
        return HostKeyValidationError(f"host key for {host}{via} is revoked in known_hosts")
    if state == "stored":
        return HostKeyValidationError(
            f"host key for {host}{via} does not match known_hosts: the server's key changed "
            "or someone is intercepting the connection (MITM). Verify the key on the server "
            "before replacing the stored one"
        )
    port_option = "" if port == 22 else f" --port {port}"
    return HostKeyValidationError(
        f"host key for {host}{via} is not in known_hosts yet. Check its fingerprint and "
        f"trust it with `egida hostkeys add {user}@{host}{port_option}` or from `egida tui`"
    )


def _translate(
    exc: BaseException,
    user: str,
    host: str,
    port: int,
    via: str = "",
    *,
    known_hosts: str | None = None,
) -> Exception:
    """Map AsyncSSH and socket errors to EGIDA errors with an actionable message."""
    if isinstance(exc, asyncssh.HostKeyNotVerifiable):
        if known_hosts is not None:
            return _host_key_error(user, host, port, via, known_hosts)
        return HostKeyValidationError(f"host key for {host}{via} could not be verified")
    if isinstance(exc, asyncssh.PermissionDenied):
        return TargetConnectionError(f"authentication to {user}@{host}{via} failed")
    if isinstance(exc, TimeoutError):
        return TargetConnectionError(f"connection to {host}:{port}{via} timed out")
    if isinstance(exc, asyncssh.Error):
        return TargetConnectionError(f"SSH negotiation with {host}{via} failed: {exc.reason}")
    return TargetConnectionError(f"could not connect to {host}:{port}{via}: {exc}")


class SSHExecutor(Executor):
    """Run commands on a host whose key is already known.

    Unknown hosts and changed host keys are always rejected and agent forwarding is never
    requested. Connection problems raise :class:`TargetConnectionError`; problems while
    running a command are returned as ``transport_error`` so the engine reports ERROR.
    Create instances with :meth:`connect`.
    """

    remote = True

    def __init__(self, host: str, connection: Any, jump: Any | None = None) -> None:
        self.host = host
        self.connection = connection
        self._jump = jump
        self.host_key_fingerprint = fingerprint(connection.get_server_host_key())

    @classmethod
    async def connect(
        cls,
        host: str,
        user: str,
        port: int = 22,
        known_hosts: str | None = None,
        key_filename: str | None = None,
        timeout: float = 10.0,
        allow_agent: bool = True,
        proxy_jump: str | None = None,
        password: str | None = None,
        connector: Connector | None = None,
        passphrase: str | None = None,
    ) -> "SSHExecutor":
        if not known_hosts:
            raise HostKeyValidationError("an existing known_hosts file is required")
        known_hosts_path = Path(known_hosts)
        _ensure_default_known_hosts(known_hosts_path)
        if not known_hosts_path.is_file():
            raise HostKeyValidationError("an existing known_hosts file is required")
        validate_known_hosts(known_hosts)
        connect_with = connector or asyncssh.connect
        jump_target = None
        if proxy_jump:
            try:
                jump_target = parse_proxy_jump(proxy_jump)
            except ValueError as exc:
                raise HostKeyValidationError(str(exc)) from exc
        keys = await ClientKeys.gather(key_filename, passphrase, allow_agent)
        try:
            if jump_target is not None:
                keys.require(f"the jump host {proxy_jump}")
            if password is None:
                keys.require(f"{user}@{host}")
            jump = None
            if jump_target is not None:
                jump_user, jump_host, jump_port = jump_target
                try:
                    jump = await connect_with(
                        jump_host,
                        **_connection_options(
                            user=jump_user,
                            port=jump_port,
                            known_hosts=known_hosts,
                            keys=keys,
                            password=None,
                            timeout=timeout,
                        ),
                    )
                except (asyncssh.Error, OSError, TimeoutError) as exc:
                    raise _translate(
                        exc,
                        jump_user,
                        jump_host,
                        jump_port,
                        " (jump host)",
                        known_hosts=known_hosts,
                    ) from exc
            options = _connection_options(
                user=user,
                port=port,
                known_hosts=known_hosts,
                keys=keys,
                password=password,
                timeout=timeout,
            )
            if jump is not None:
                options["tunnel"] = jump
            try:
                connection = await connect_with(host, **options)
            except (asyncssh.Error, OSError, TimeoutError) as exc:
                if jump is not None:
                    jump.close()
                via = f" via {proxy_jump}" if proxy_jump else ""
                raise _translate(exc, user, host, port, via, known_hosts=known_hosts) from exc
        finally:
            keys.close()
        return cls(host, connection, jump)

    async def run(
        self, command: str, *, timeout: float = 10.0, stdin: str | None = None
    ) -> ExecutionResult:
        try:
            # asyncssh sends neither data nor EOF for input="", so a reader such as
            # ``tee`` would wait until the timeout: empty input is end-of-file at once.
            if not stdin:
                completed = await self.connection.run(
                    command, check=False, timeout=timeout, stdin=asyncssh.DEVNULL
                )
            else:
                completed = await self.connection.run(
                    command, check=False, timeout=timeout, input=stdin
                )
        except (asyncssh.TimeoutError, TimeoutError):
            return ExecutionResult(command=command, stderr="command timed out", timed_out=True)
        except (asyncssh.Error, OSError, EOFError) as exc:
            return ExecutionResult(
                command=command, transport_error=f"SSH channel error: {type(exc).__name__}"
            )
        out = _text(completed.stdout)
        err = _text(completed.stderr)
        if completed.exit_status is None or completed.exit_status < 0:
            return ExecutionResult(
                command=command,
                stdout=out,
                stderr=err,
                transport_error="SSH channel closed without exit status",
            )
        return ExecutionResult(
            command=command, stdout=out, stderr=err, return_code=completed.exit_status
        )

    async def close(self) -> None:
        self.connection.close()
        await self.connection.wait_closed()
        if self._jump is not None:
            self._jump.close()
            await self._jump.wait_closed()
            self._jump = None


def _text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode(errors="replace")
    return str(value)
