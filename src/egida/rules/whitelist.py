"""Read-only command whitelist for audit checks.

A rule's ``check.command`` must match one of the templates below token by token, with
every placeholder validated by its own pattern. Anything else is rejected when the
catalogue is loaded, so a rule can never reach a target with a command that writes,
pipes, redirects or runs a shell.
"""

import re
import shlex
from collections.abc import Callable, Mapping
from dataclasses import dataclass

_SAFE_PATH = re.compile(r"^/[A-Za-z0-9._@%+=:,/-]*$")
SYSCTL_KEY = r"[a-z0-9_-]+([./][a-z0-9_*-]+)*"

#: Files whose content is secret. Their metadata may be inspected, never their content.
SECRET_PATHS = (
    re.compile(r"^/etc/g?shadow-?$"),
    re.compile(r"^/etc/security/opasswd$"),
    re.compile(r"^/etc/ssh/ssh_host_[a-z0-9]+_key$"),
    re.compile(r"(^|/)\.ssh/id_[a-z0-9]+$"),
    re.compile(r"\.(key|pem|p12|pfx)$"),
)


def safe_path(value: str) -> bool:
    if not _SAFE_PATH.match(value):
        return False
    return ".." not in value.split("/")


def _readable_path(value: str) -> bool:
    return safe_path(value) and not any(pattern.search(value) for pattern in SECRET_PATHS)


def _pattern(expression: str) -> Callable[[str], bool]:
    compiled = re.compile(expression)
    return lambda value: compiled.fullmatch(value) is not None


def _choice(*options: str) -> Callable[[str], bool]:
    return lambda value: value in options


PLACEHOLDERS: dict[str, Callable[[str], bool]] = {
    "path": safe_path,
    "readable_path": _readable_path,
    "unit": _pattern(r"[A-Za-z0-9@._:-]+"),
    "package": _pattern(r"[A-Za-z0-9][A-Za-z0-9.+_:-]*"),
    "sysctl": _pattern(SYSCTL_KEY),
    "stat_format": _choice("%a", "%a %U %G", "%U %G %a"),
    "dpkg_format": _choice("${Status}", "${Status} ${Version}"),
    "findmnt_columns": _pattern(r"[A-Z-]+(,[A-Z-]+)*"),
    "perm": _choice("-4000", "-2000", "-0002"),
    "type": _choice("f", "d"),
}


@dataclass(frozen=True)
class CommandSpec:
    template: str
    description: str

    @property
    def tokens(self) -> list[str]:
        return self.template.split()

    @property
    def program(self) -> str:
        return self.tokens[0]

    def matches(
        self, argv: list[str], placeholders: Mapping[str, Callable[[str], bool]] | None = None
    ) -> bool:
        checks = PLACEHOLDERS if placeholders is None else placeholders
        tokens = self.tokens
        if len(tokens) != len(argv):
            return False
        for expected, actual in zip(tokens, argv, strict=True):
            if expected.startswith("{") and expected.endswith("}"):
                if not checks[expected[1:-1]](actual):
                    return False
            elif expected != actual:
                return False
        return True


WHITELIST: tuple[CommandSpec, ...] = (
    CommandSpec("cat -- {readable_path}", "read a non-secret file"),
    CommandSpec("stat -c {stat_format} -- {path}", "file mode and owner"),
    CommandSpec("stat -L -c {stat_format} -- {path}", "file mode and owner, following links"),
    CommandSpec("test -e {path}", "path exists"),
    CommandSpec("test -f {path}", "regular file exists"),
    CommandSpec("test -d {path}", "directory exists"),
    CommandSpec("find {path} -xdev -type {type} -perm {perm}", "files with special bits"),
    CommandSpec("sysctl -n {sysctl}", "one kernel parameter"),
    CommandSpec("sshd -T", "effective sshd configuration"),
    CommandSpec("systemctl is-active {unit}", "unit state"),
    CommandSpec("systemctl is-enabled {unit}", "unit enablement"),
    CommandSpec("rc-service {unit} status", "OpenRC service state"),
    CommandSpec("rc-update show", "OpenRC runlevels"),
    CommandSpec("ss -lntu", "listening sockets"),
    CommandSpec("ss -lntup", "listening sockets with processes"),
    CommandSpec("netstat -lntu", "listening sockets (legacy)"),
    CommandSpec("dpkg-query -W -f {dpkg_format} -- {package}", "Debian package state"),
    CommandSpec("rpm -q -- {package}", "RPM package state"),
    CommandSpec("apk info --exists -- {package}", "Alpine package state"),
    CommandSpec("getent passwd", "account database"),
    CommandSpec("getent group", "group database"),
    CommandSpec("id -u", "current UID"),
    CommandSpec("uname -r", "kernel release"),
    CommandSpec("ufw status", "UFW state"),
    CommandSpec("ufw status verbose", "UFW state and defaults"),
    CommandSpec("nft list ruleset", "nftables ruleset"),
    CommandSpec("iptables -S", "iptables rules"),
    CommandSpec("firewall-cmd --state", "firewalld state"),
    CommandSpec("findmnt -n -o {findmnt_columns} -T {path}", "mount options of a path"),
    CommandSpec("auditctl -l", "loaded audit rules"),
)


def split(command: str) -> list[str]:
    """Tokenize like a POSIX shell would, without ever invoking one."""
    return shlex.split(command)


def match(command: str) -> CommandSpec | None:
    try:
        argv = split(command)
    except ValueError:
        return None
    if not argv:
        return None
    return next((spec for spec in WHITELIST if spec.matches(argv)), None)


def is_allowed(command: str) -> bool:
    return match(command) is not None


def canonical(command: str) -> str:
    """The command re-quoted for a POSIX shell.

    SSH hands the command line to the remote login shell, so every argument must be quoted
    exactly as the whitelist tokenized it (``${Status}`` would otherwise be expanded).
    """
    return shlex.join(split(command))


def program_of(command: str) -> str:
    """Program name of a command (its first token)."""
    argv = split(command)
    return argv[0] if argv else ""
