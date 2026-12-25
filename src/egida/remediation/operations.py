"""Write operations of apply mode.

Apply mode never runs rule text. Fix handlers build their steps from typed parameters and
every write step must match one of the templates below, token by token, with each
placeholder checked by its own validator. This list is separate from the read-only audit
whitelist (:mod:`egida.rules.whitelist`), which never gains a writing program.

Files are only rewritten through a staging copy next to the target (``cp -a`` keeps owner,
mode and SELinux context, ``tee`` fills it from stdin, ``mv -f`` replaces the target in one
rename), and only the files in :data:`MANAGED_FILES` can be rewritten at all. Server-side
backups live in a per-run directory under :data:`BACKUP_ROOT`.
"""

import re
import shlex
from collections.abc import Callable
from dataclasses import dataclass

from egida.rules.whitelist import SYSCTL_KEY, CommandSpec, safe_path, split

BACKUP_ROOT = "/var/backups/egida"
#: Sorted after distribution files (``99-sysctl.conf``) so its values win at boot.
SYSCTL_FILE = "/etc/sysctl.d/99-zz-egida-hardening.conf"
LOGIN_DEFS = "/etc/login.defs"
SSHD_CONFIG = "/etc/ssh/sshd_config"
FSTAB = "/etc/fstab"
MANAGED_FILES = frozenset({LOGIN_DEFS, SYSCTL_FILE, SSHD_CONFIG, FSTAB})
#: Mount points a mount_options fix may remount, and the options it may add; each maps to
#: its opposite, which only an undo uses to put back what the fix took away.
MOUNT_POINTS = frozenset({"/tmp", "/dev/shm"})
MOUNT_FLAGS = {"nosuid": "suid", "nodev": "dev", "noexec": "exec"}
#: Per-mount flags a remount carries over from the live mount. Given both a source and a
#: path, mount(8) ignores /etc/fstab and sets exactly the flags listed (``rw`` plus
#: these), so every one the mount has must be repeated; file system options such as a
#: tmpfs ``size`` are not flags and stay as they are.
REMOUNT_FLAGS = ("nosuid", "nodev", "noexec", "nosymfollow")
_MOUNT_SOURCE = re.compile(r"/?[A-Za-z0-9_][A-Za-z0-9_.:@+/-]{0,127}")
STAGING_SUFFIX = ".egida-new"


@dataclass(frozen=True)
class Service:
    """A daemon a ``service_state`` fix may stop and disable, and its names per init."""

    #: systemd units in stop order: sockets and paths first, so nothing restarts it.
    systemd: tuple[str, ...]
    openrc: str


#: The only services apply mode may stop. Each is a daemon servers rarely need; sshd,
#: networking, logging and login services are never listed, so they can never be stopped.
SERVICES: dict[str, Service] = {
    "avahi-daemon": Service(("avahi-daemon.socket", "avahi-daemon.service"), "avahi-daemon"),
    "cups": Service(("cups.socket", "cups.path", "cups.service"), "cupsd"),
    "rpcbind": Service(("rpcbind.socket", "rpcbind.service"), "rpcbind"),
}
MAX_SERVICE_UNITS = max(len(service.systemd) for service in SERVICES.values())
_SYSTEMD_UNITS = frozenset(unit for service in SERVICES.values() for unit in service.systemd)
_OPENRC_SERVICES = frozenset(service.openrc for service in SERVICES.values())
_RUNLEVEL = re.compile(r"[a-z][a-z0-9_-]*")

RUN_ID = r"[0-9]{8}T[0-9]{6}Z"
_BACKUP_DIR = re.compile(rf"{re.escape(BACKUP_ROOT)}/{RUN_ID}")
_BACKUP_FILE = re.compile(rf"{re.escape(BACKUP_ROOT)}/{RUN_ID}/[0-9]{{2}}-[A-Za-z0-9._-]+")
#: Anti-lockout watchdog script and its confirmation marker, per change (and per undo).
_WATCHDOG = re.compile(rf"{re.escape(BACKUP_ROOT)}/{RUN_ID}/[0-9]{{2}}-(undo-)?watchdog\.sh")
_MARKER = re.compile(rf"{re.escape(BACKUP_ROOT)}/{RUN_ID}/[0-9]{{2}}-(undo-)?confirmed")
_WATCHDOG_PID = re.compile(rf"{re.escape(BACKUP_ROOT)}/{RUN_ID}/[0-9]{{2}}-(undo-)?watchdog\.pid")
_WATCHDOG_UNIT = re.compile(rf"egida-watchdog-{RUN_ID}-[0-9]{{2}}(-undo)?")
#: No setuid or setgid bits, ever: a mode can at most keep the sticky bit.
_MODE = re.compile(r"[01]?[0-7]{3}")
_SYSCTL_ASSIGNMENT = re.compile(rf"(?P<key>{SYSCTL_KEY})=-?[0-9]+")
#: Switches the kernel never lets go back until reboot: they could not be undone.
ONE_WAY_SYSCTL = frozenset(
    {"kernel.modules_disabled", "kernel.kexec_load_disabled", "kernel.io_uring_disabled"}
)


def _backup_file(value: str) -> bool:
    if _BACKUP_FILE.fullmatch(value) is None:
        return False
    reserved = (_WATCHDOG, _MARKER, _WATCHDOG_PID)
    return not any(pattern.fullmatch(value) for pattern in reserved)


def _managed(value: str) -> bool:
    return value in MANAGED_FILES


def _staging(value: str) -> bool:
    return value.endswith(STAGING_SUFFIX) and value.removesuffix(STAGING_SUFFIX) in MANAGED_FILES


def _chmod_target(value: str) -> bool:
    return safe_path(value) and value != "/" and not value.endswith("/")


def _sysctl_assignment(value: str) -> bool:
    match = _SYSCTL_ASSIGNMENT.fullmatch(value)
    if match is None:
        return False
    key = match.group("key")
    return "*" not in key and key not in ONE_WAY_SYSCTL


def _remount_options(value: str) -> bool:
    """``remount,`` and one or more of the listed flags or their opposites, once each."""
    head, _, rest = value.partition(",")
    flags = rest.split(",")
    allowed = {*MOUNT_FLAGS, *MOUNT_FLAGS.values()}
    return (
        head == "remount" and bool(rest) and set(flags) <= allowed and len(set(flags)) == len(flags)
    )


def _remount_flags(value: str) -> bool:
    """``remount,rw`` and then any of ``REMOUNT_FLAGS``, once each."""
    head, mode, *flags = value.split(",")
    return (
        head == "remount"
        and mode == "rw"
        and set(flags) <= set(REMOUNT_FLAGS)
        and len(set(flags)) == len(flags)
    )


def _mount_source(value: str) -> bool:
    return _MOUNT_SOURCE.fullmatch(value) is not None and ".." not in value.split("/")


def _full(pattern: re.Pattern[str]) -> Callable[[str], bool]:
    return lambda value: pattern.fullmatch(value) is not None


PLACEHOLDERS: dict[str, Callable[[str], bool]] = {
    "backup_dir": _full(_BACKUP_DIR),
    "backup_file": _backup_file,
    "watchdog_file": _full(_WATCHDOG),
    "marker_file": _full(_MARKER),
    "watchdog_pid": _full(_WATCHDOG_PID),
    "watchdog_unit": _full(_WATCHDOG_UNIT),
    "ssh_unit": lambda value: value in {"ssh", "sshd"},
    "sshd_staging": lambda value: value == SSHD_CONFIG + STAGING_SUFFIX,
    "managed_file": _managed,
    "staging_file": _staging,
    "sysctl_file": lambda value: value == SYSCTL_FILE,
    "mode": _full(_MODE),
    "chmod_target": _chmod_target,
    "sysctl_assignment": _sysctl_assignment,
    "service_unit": lambda value: value in _SYSTEMD_UNITS,
    "openrc_service": lambda value: value in _OPENRC_SERVICES,
    "runlevel": _full(_RUNLEVEL),
    "remount_options": _remount_options,
    "remount_flags": _remount_flags,
    "mount_source": _mount_source,
    "mount_point": lambda value: value in MOUNT_POINTS,
}

OPERATIONS: tuple[CommandSpec, ...] = (
    CommandSpec("mkdir -p -m 0700 -- {backup_dir}", "per-run backup directory"),
    CommandSpec("cp -a -- {managed_file} {backup_file}", "back up a managed file"),
    CommandSpec("cp -a -- {managed_file} {staging_file}", "stage a copy with its attributes"),
    CommandSpec("cp -a -- {backup_file} {staging_file}", "stage a backup for restore"),
    CommandSpec("tee -- {staging_file}", "write the staged content from stdin"),
    CommandSpec("chmod {mode} -- {staging_file}", "mode of a new staged file"),
    CommandSpec("mv -f -- {staging_file} {managed_file}", "replace a managed file atomically"),
    CommandSpec("rm -f -- {staging_file}", "discard a staged file"),
    CommandSpec("rm -f -- {sysctl_file}", "remove the EGIDA sysctl file it created"),
    CommandSpec("chmod {mode} -- {chmod_target}", "change a file mode"),
    CommandSpec("sysctl -w {sysctl_assignment}", "set one kernel parameter now"),
    # Anti-lockout flow for sshd changes.
    CommandSpec("sshd -t -f {sshd_staging}", "validate a staged sshd configuration"),
    CommandSpec("tee -- {watchdog_file}", "write the rollback watchdog (fixed template)"),
    CommandSpec("tee -- {marker_file}", "confirm a change so the watchdog stands down"),
    CommandSpec(
        "systemd-run --unit {watchdog_unit} --collect -- /bin/sh {watchdog_file}",
        "start the watchdog outside the SSH session (systemd)",
    ),
    # Its own pidfile: without one, start-stop-daemon matches any running /bin/sh.
    CommandSpec(
        "start-stop-daemon --start --background --make-pidfile --pidfile {watchdog_pid} "
        "--exec /bin/sh -- {watchdog_file}",
        "start the watchdog outside the SSH session (OpenRC)",
    ),
    CommandSpec("systemctl reload {ssh_unit}", "reload sshd; open sessions stay"),
    CommandSpec("rc-service sshd reload", "reload sshd on OpenRC"),
    # service_state: stop and disable a listed service, and the reverse for undo. All the
    # units of one service go in one command, so systemd runs them as one transaction: a
    # socket stopped on its own while its service runs gets its job cancelled.
    *(
        CommandSpec(f"systemctl {verb} " + " ".join(["{service_unit}"] * count), description)
        for verb, description in (
            ("stop", "stop listed units"),
            ("disable", "disable listed units"),
            ("start", "start listed units again (undo)"),
            ("enable", "enable listed units again (undo)"),
        )
        for count in range(1, MAX_SERVICE_UNITS + 1)
    ),
    CommandSpec("rc-service {openrc_service} stop", "stop a listed OpenRC service"),
    CommandSpec("rc-service {openrc_service} start", "start a listed OpenRC service (undo)"),
    CommandSpec("rc-update del {openrc_service} {runlevel}", "remove it from a runlevel"),
    CommandSpec("rc-update add {openrc_service} {runlevel}", "add it back (undo)"),
    # mount_options: change the flags of a listed mount now; /etc/fstab keeps them at boot.
    # Source and path both given, so mount(8) applies only these flags, not the fstab entry.
    CommandSpec(
        "mount -o {remount_flags} {mount_source} {mount_point}", "remount with these flags"
    ),
    # The form EGIDA 0.2.x recorded in undo steps; mount(8) also applies the fstab entry.
    CommandSpec("mount -o {remount_options} {mount_point}", "remount (recorded undo)"),
)

#: Operations a recorded undo may contain; anything that arms, confirms or writes content
#: from stdin is reserved to a live, guarded apply.
UNDO_PROGRAMS = frozenset(
    {"cp", "mv", "rm", "chmod", "sysctl", "systemctl", "rc-service", "rc-update", "mount"}
)


def match(command: str) -> CommandSpec | None:
    try:
        argv = split(command)
    except ValueError:
        return None
    if not argv:
        return None
    return next((spec for spec in OPERATIONS if spec.matches(argv, PLACEHOLDERS)), None)


def is_allowed(command: str) -> bool:
    return match(command) is not None


def service_units(command: str) -> list[str]:
    """The units or OpenRC service a start/stop/enable/disable operation acts on."""
    argv = command.split()
    match argv:
        case ["systemctl", "stop" | "disable" | "start" | "enable", *units]:
            return units
        case ["rc-service", name, "stop" | "start"]:
            return [name]
        case ["rc-update", "del" | "add", name, _runlevel]:
            return [name]
    return []


def operation(*argv: str) -> str:
    """Build a write command from separate arguments and check it against the list."""
    command = shlex.join(argv)
    if not is_allowed(command):
        raise ValueError(f"not an allowed apply operation: {command}")
    return command
