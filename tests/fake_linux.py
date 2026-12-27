"""A stateful fake Linux host for apply-mode tests: files, modes, kernel parameters,
services and mounts.

It understands the discovery commands, the read commands fix handlers use and every
apply operation, and changes its state the way the real programs would.
"""

import shlex
from dataclasses import dataclass, field

from egida.execution.base import ENVIRONMENT_PREFIX, ExecutionResult, Executor
from egida.privileges.sudo import NONINTERACTIVE_PREFIX, PASSWORD_PREFIX
from tests.fakes import DEBIAN_OS_RELEASE

#: ``sudo -S`` without ``-k``: with a ticket, sudo reads no password from stdin.
_CACHED_PREFIX = "sudo -S -p '' -- "

TOOLS = (
    "/usr/bin:\ncat\ngetent\nid\nstat\nsudo\nsysctl\nsystemctl\ntest\nuname\n"
    "/usr/sbin:\nsshd\n/sbin:\nrc-service\nrc-update\nfindmnt\nmount\n"
)
SSHD_CONFIG = "/etc/ssh/sshd_config"
SSHD_DEFAULTS = {
    "permitrootlogin": "prohibit-password",
    "passwordauthentication": "yes",
    "permitemptypasswords": "no",
    "maxauthtries": "6",
    "x11forwarding": "no",
    "ciphers": "chacha20-poly1305@openssh.com,aes128-ctr,aes256-gcm@openssh.com",
    "macs": "hmac-sha2-256-etm@openssh.com,hmac-sha1",
    "kexalgorithms": "curve25519-sha256,diffie-hellman-group14-sha256",
}


def effective_sshd(content: str) -> dict[str, str]:
    """What ``sshd -T`` prints: the first value of each option, before any Match block."""
    values: dict[str, str] = {}
    for raw in content.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, _, value = line.partition(" ")
        if key.lower() == "match":
            break
        values.setdefault(key.lower(), value.strip())
    return {**SSHD_DEFAULTS, **values}


@dataclass
class File:
    content: str
    mode: str = "644"


@dataclass
class Unit:
    """A systemd unit (``enabled`` is its is-enabled state) or an OpenRC service."""

    enabled: str = "enabled"
    active: bool = True
    runlevels: list[str] = field(default_factory=lambda: ["default"])


def _unit_name(unit: str) -> str:
    return unit if "." in unit else f"{unit}.service"


def _mode(value: str) -> str:
    return format(int(value, 8), "o")


#: Per-mount flags, as opposed to file system options such as a tmpfs ``size``.
_VFS_FLAGS = frozenset(
    {"nosuid", "suid", "nodev", "dev", "noexec", "exec", "nosymfollow", "symfollow"}
)


def _ok(stdout: str = "") -> ExecutionResult:
    return ExecutionResult(command="", stdout=stdout, return_code=0)


def _error(stderr: str, code: int = 1) -> ExecutionResult:
    return ExecutionResult(command="", stderr=stderr, return_code=code)


class FakeLinux(Executor):
    remote = True
    host_key_fingerprint = "ssh-ed25519 SHA256:fake"

    def __init__(
        self,
        files: dict[str, File] | None = None,
        sysctl: dict[str, str] | None = None,
        *,
        uid: int = 0,
        sudo: str | None = None,
        sudo_password: str | None = None,
        sudo_ticket: bool = False,
        doas: str | None = None,
        failing: tuple[str, ...] = (),
        frozen_sysctl: tuple[str, ...] = (),
        init: str = "systemd",
        ssh_unit: str = "ssh",
        units: dict[str, Unit] | None = None,
        mounts: dict[str, list[str]] | None = None,
    ) -> None:
        self.files = dict(files or {})
        self.sysctl = dict(sysctl or {})
        self.dirs: set[str] = set()
        self.uid = uid
        #: None (no sudo), "nopasswd" or "password".
        self.sudo = sudo
        self.sudo_password = sudo_password
        #: Like Fedora's sudo over one SSH connection: once a password is accepted, later
        #: ``sudo -n`` runs, and ``sudo -S`` without ``-k`` no longer reads the password,
        #: so it reaches the command's stdin.
        self.sudo_ticket = sudo_ticket
        self.ticket = False
        #: None (no doas), "nopass", "password" (doas.conf without nopass) or "limited"
        #: (``permit nopass ... cmd true`` only). With doas and no sudo, discovery finds
        #: doas only, like Alpine.
        self.doas = doas
        self.failing = failing
        self.frozen_sysctl = frozen_sysctl
        self.commands: list[str] = []
        self.stdins: dict[str, str] = {}
        self.init = init
        self.ssh_unit = ssh_unit
        #: systemd units by full name (``cups.service``), or OpenRC services by name.
        self.units = dict(units or {})
        #: Live mount options by mount point; "/" is always mounted.
        self.mounts = {"/": ["rw", "relatime"], **(mounts or {})}
        self.reloads = 0
        #: Simulate a watchdog whose timer expires just before EGIDA confirms.
        self.fire_before_confirm = False
        #: Watchdog scripts started and not yet fired.
        self.watchdogs: list[str] = []

    def fire_watchdogs(self) -> None:
        """Let every armed watchdog's timer expire, as the server would."""
        while self.watchdogs:
            script = self.files[self.watchdogs.pop(0)].content.splitlines()
            marker = next(line for line in script if line.startswith("[ -e "))
            if shlex.split(marker)[2] in self.files:
                continue
            for command in script[-1].split(" && "):
                self._program(shlex.split(command), None)

    def _fstab_options(self, path: str) -> list[str] | None:
        fstab = self.files.get("/etc/fstab")
        for line in (fstab.content if fstab else "").splitlines():
            fields = line.split()
            if len(fields) >= 4 and not fields[0].startswith("#") and fields[1] == path:
                return fields[3].split(",")
        return None

    def _systemctl(self, verb: str, names: list[str]) -> ExecutionResult:
        """One systemctl transaction over ``names``, as systemd orders it."""
        missing = [name for name in names if name not in self.units]
        if self.init != "systemd" or missing or not names:
            return _error(f"Failed to {verb} {' '.join(missing)}: Unit not loaded.", 5)
        units = [self.units[name] for name in names]
        if verb in {"enable", "disable"}:
            for unit in units:
                if unit.enabled in {"enabled", "disabled"}:
                    unit.enabled = "enabled" if verb == "enable" else "disabled"
            return _ok()
        if verb == "stop":
            for name in names:
                service = self.units.get(name.removesuffix(".socket") + ".service")
                # Like avahi on Debian: a socket stopped alone while its service runs.
                if name.endswith(".socket") and service and service.active:
                    if name.removesuffix(".socket") + ".service" not in names:
                        return _error(f"Job for {name} canceled.")
        for unit in units:
            unit.active = verb == "start"
        for name in names:
            socket = self.units.get(name.removesuffix(".service") + ".socket")
            # A live socket starts its service again on the next connection.
            if verb == "stop" and socket is not None and socket.active:
                self.units[name].active = True
        return _ok()

    def sshd_t(self) -> dict[str, str]:
        return effective_sshd(self.files[SSHD_CONFIG].content)

    async def run(
        self, command: str, *, timeout: float = 10.0, stdin: str | None = None
    ) -> ExecutionResult:
        self.commands.append(command)
        result = self._dispatch(command, stdin)
        return result.model_copy(update={"command": command})

    def _dispatch(self, command: str, stdin: str | None) -> ExecutionResult:
        bare = command.removeprefix(ENVIRONMENT_PREFIX + " ")
        if bare.startswith("doas -n "):
            argv = shlex.split(bare)[2:]
            argv = argv[1:] if argv[:1] == ["--"] else argv
            if self.doas == "password":
                return _error("doas: Authentication required")
            if self.doas is None or (self.doas == "limited" and argv != ["true"]):
                return _error("doas: Operation not permitted")
            if argv in (["true"], ["/bin/sh", "-c", "true"]):
                return _ok()
            bare = shlex.join(argv)
        elif bare == "sudo -n -v":
            return _ok() if self.sudo == "nopasswd" else _error("sudo: a password is required")
        if bare == "sudo -n -l":
            return _error("sudo: a password is required")
        if bare.startswith(NONINTERACTIVE_PREFIX):
            if self.sudo != "nopasswd" and not self.ticket:
                return _error("sudo: a password is required")
            bare = bare.removeprefix(NONINTERACTIVE_PREFIX)
        elif self.ticket and bare.startswith(_CACHED_PREFIX):
            bare = bare.removeprefix(_CACHED_PREFIX)  # stdin, password included, goes on
        elif bare == "sudo -S -p '' -v" or bare.startswith(PASSWORD_PREFIX):
            secret = f"{self.sudo_password}\n"
            if self.sudo != "password" or not (stdin or "").startswith(secret):
                return _error("sudo: 1 incorrect password attempt")
            stdin = (stdin or "")[len(secret) :] or None
            self.ticket = self.sudo_ticket
            if bare == "sudo -S -p '' -v":
                return _ok()
            bare = bare.removeprefix(PASSWORD_PREFIX)
        if stdin is not None:
            self.stdins[bare] = stdin
        if any(bare.startswith(prefix) for prefix in self.failing):
            return _error("simulated failure")
        return self._program(shlex.split(bare), stdin)

    def _program(self, argv: list[str], stdin: str | None) -> ExecutionResult:
        match argv:
            case ["id", "-u"]:
                return _ok(f"{self.uid}\n")
            case ["id", "-un"]:
                return _ok("root\n" if self.uid == 0 else "admin\n")
            case ["uname", flag]:
                return _ok({"-r": "6.1.0-18-amd64\n", "-m": "x86_64\n", "-n": "web01\n"}[flag])
            case ["ls", "-1", "--", *_]:
                tools = TOOLS
                if self.doas is not None:
                    found = "doas\n" if self.sudo is None else "doas\nsudo\n"
                    tools = tools.replace("sudo\n", found)
                return ExecutionResult(command="", stdout=tools, return_code=2)
            case ["test", "-d", "/run/systemd/system"]:
                return _ok() if self.init == "systemd" else _error("", 1)
            case ["test", "-d", "/run/openrc"]:
                return _ok() if self.init == "openrc" else _error("", 1)
            case ["sshd", "-T"]:
                if SSHD_CONFIG not in self.files:
                    return _error("sshd: no config", 255)
                return _ok("".join(f"{key} {value}\n" for key, value in self.sshd_t().items()))
            case ["sshd", "-t", "-f", path]:
                if path not in self.files:
                    return _error(f"{path}: No such file or directory", 255)
                if "Invalid" in self.files[path].content:
                    return _error(f"{path}: Bad configuration option: Invalid", 255)
                return _ok()
            case ["systemctl", "is-active", unit]:
                if self.init == "systemd" and unit == self.ssh_unit:
                    return _ok("active\n")
                found = self.units.get(_unit_name(unit)) if self.init == "systemd" else None
                if found is not None and found.active:
                    return _ok("active\n")
                return ExecutionResult(command="", stdout="inactive\n", return_code=3)
            case ["systemctl", "is-enabled", unit] if self.init == "systemd":
                if (found := self.units.get(_unit_name(unit))) is None:
                    return _error(f"Failed to get unit file state for {unit}: No such file")
                code = 0 if found.enabled in {"enabled", "static"} else 1
                return ExecutionResult(command="", stdout=found.enabled + "\n", return_code=code)
            case ["systemctl", "stop" | "start" | "disable" | "enable" as verb, *names]:
                return self._systemctl(verb, names)
            case ["rc-update", "show"] if self.init == "openrc":
                lines = [
                    f"{name:>20} | {' '.join(unit.runlevels)}"
                    for name, unit in sorted(self.units.items())
                    if unit.runlevels
                ]
                return _ok("".join(line + "\n" for line in lines))
            case ["rc-update", "del" | "add" as verb, name, runlevel] if self.init == "openrc":
                if (found := self.units.get(name)) is None:
                    return _error(f" * rc-update: service `{name}' does not exist")
                if verb == "add" and runlevel not in found.runlevels:
                    found.runlevels.append(runlevel)
                elif verb == "del" and runlevel in found.runlevels:
                    found.runlevels.remove(runlevel)
                return _ok()
            case ["rc-service", name, "status" | "stop" | "start" as verb] if (
                self.init == "openrc" and name != "sshd"
            ):
                if (found := self.units.get(name)) is None:
                    return _error(f" * rc-service: service `{name}' does not exist")
                if verb == "status":
                    if found.active:
                        return _ok(" * status: started\n")
                    return ExecutionResult(command="", stdout=" * status: stopped\n", return_code=3)
                found.active = verb == "start"
                return _ok()
            case ["rc-service", "sshd", "status"]:
                return _ok(" * status: started\n") if self.init == "openrc" else _error("", 1)
            case ["systemctl", "reload", unit] if unit == self.ssh_unit:
                self.reloads += 1
                return _ok()
            case ["rc-service", "sshd", "reload"] if self.init == "openrc":
                self.reloads += 1
                return _ok()
            case ["systemd-run", "--unit", _unit, "--collect", "--", "/bin/sh", script]:
                if self.init != "systemd" or script not in self.files:
                    return _error("systemd-run: failed")
                self.watchdogs.append(script)
                return _ok()
            case [
                "start-stop-daemon",
                "--start",
                "--background",
                "--make-pidfile",
                "--pidfile",
                pidfile,
                "--exec",
                "/bin/sh",
                "--",
                script,
            ]:
                if self.init != "openrc" or script not in self.files:
                    return _error("start-stop-daemon: failed")
                if pidfile in self.files:
                    return _error(" * start-stop-daemon: /bin/sh is already running")
                self.files[pidfile] = File("4242\n")
                self.watchdogs.append(script)
                return _ok()
            case ["cat", "--", "/proc/mounts"]:
                lines = [
                    f"{'tmpfs' if path != '/' else '/dev/sda1'} {path} "
                    f"{'tmpfs' if path != '/' else 'ext4'} {','.join(options)} 0 0"
                    for path, options in self.mounts.items()
                ]
                return _ok("".join(line + "\n" for line in lines))
            case ["findmnt", "-n", "-o", "TARGET,OPTIONS", "-T", path]:
                target = path if path in self.mounts else "/"
                return _ok(f"{target} {','.join(self.mounts[target])}\n")
            case ["mount", "-o", options, path]:
                # Only a path: like mount(8), also apply the options of its fstab entry.
                head, _, flags = options.partition(",")
                if head != "remount" or path not in self.mounts:
                    return _error(f"mount: {path}: mount point not mounted or bad option", 32)
                entry = self._fstab_options(path)
                listed = [*(entry or []), *flags.split(",")]
                live = self.mounts[path]
                for option in (option for option in listed if "=" in option):
                    key = option.split("=")[0] + "="
                    live[:] = [o for o in live if not o.startswith(key)] + [option]
                for flag in (option for option in listed if option in _VFS_FLAGS):
                    opposite = flag[2:] if flag.startswith("no") else f"no{flag}"
                    if opposite in live:
                        live.remove(opposite)
                    if flag.startswith("no") and flag not in live:
                        live.append(flag)
                return _ok()
            case ["mount", "-o", options, _source, path]:
                # Source and path: fstab is not read, and the per-mount flags become
                # exactly those listed (an unlisted nosuid is cleared).
                head, _, flags = options.partition(",")
                if head != "remount" or path not in self.mounts:
                    return _error(f"mount: {path}: mount point not mounted or bad option", 32)
                listed = flags.split(",")
                live = self.mounts[path]
                live[:] = [o for o in live if o not in _VFS_FLAGS] + [
                    flag for flag in listed if flag.startswith("no")
                ]
                return _ok()
            case ["cat", "--", "/etc/os-release"]:
                return _ok(DEBIAN_OS_RELEASE)
            case ["cat", "--", path] if path.startswith("/proc/sys/"):
                key = path.removeprefix("/proc/sys/").replace("/", ".")
                if key in self.sysctl:
                    return _ok(self.sysctl[key] + "\n")
                return _error(f"cat: {path}: No such file or directory")
            case ["cat", "--", path]:
                if path in self.files:
                    return _ok(self.files[path].content)
                return _error(f"cat: {path}: No such file or directory")
            case ["stat", "-c", "%a", "--", path] | ["stat", "-L", "-c", "%a", "--", path]:
                if path in self.files:
                    return _ok(self.files[path].mode + "\n")
                return _error(f"stat: cannot statx '{path}': No such file or directory")
            case ["sysctl", "-n", key]:
                if key in self.sysctl:
                    return _ok(self.sysctl[key] + "\n")
                return _error(f"sysctl: cannot stat /proc/sys/{key}", 255)
            case ["sysctl", "-w", assignment]:
                key, value = assignment.split("=", 1)
                if key not in self.sysctl:
                    return _error(f"sysctl: cannot stat /proc/sys/{key}", 255)
                if key not in self.frozen_sysctl:
                    self.sysctl[key] = value
                return _ok(f"{key} = {value}\n")
            case ["mkdir", "-p", "-m", "0700", "--", path]:
                self.dirs.add(path)
                return _ok()
            case ["cp", "-a", "--", source, target]:
                if source not in self.files:
                    return _error(f"cp: cannot stat '{source}': No such file or directory")
                parent = target.rsplit("/", 1)[0]
                if parent.startswith("/var/backups/egida/") and parent not in self.dirs:
                    return _error(f"cp: cannot create regular file '{target}'")
                self.files[target] = File(self.files[source].content, self.files[source].mode)
                return _ok()
            case ["tee", "--", path]:
                if path.endswith("confirmed") and self.fire_before_confirm:
                    self.fire_watchdogs()
                mode = self.files[path].mode if path in self.files else "644"
                self.files[path] = File(stdin or "", mode)
                return _ok(stdin or "")
            case ["chmod", mode, "--", path]:
                if path not in self.files:
                    return _error(f"chmod: cannot access '{path}': No such file or directory")
                self.files[path].mode = _mode(mode)
                return _ok()
            case ["mv", "-f", "--", source, target]:
                if source not in self.files:
                    return _error(f"mv: cannot stat '{source}': No such file or directory")
                self.files[target] = self.files.pop(source)
                return _ok()
            case ["rm", "-f", "--", path]:
                self.files.pop(path, None)
                return _ok()
        return _error("command not found", 127)
