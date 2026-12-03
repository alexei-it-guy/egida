"""Generate a least-privilege sudoers allowlist for the privileged rules of a profile.

EGIDA only prints the file. The administrator reviews and installs it, so the target is
never modified by EGIDA itself.
"""

import re
import shlex

from egida import __version__
from egida.core.engine import commands_for
from egida.core.models import AuditRule, PrivilegeLevel, TargetFacts
from egida.rules.whitelist import program_of

ALIAS = "EGIDA_AUDIT"

# First match in the fixed PATH order on merged-/usr Debian and Ubuntu releases.
DEFAULT_TOOL_PATHS = {
    "auditctl": "/usr/sbin/auditctl",
    "cat": "/usr/bin/cat",
    "dpkg-query": "/usr/bin/dpkg-query",
    "find": "/usr/bin/find",
    "findmnt": "/usr/bin/findmnt",
    "getent": "/usr/bin/getent",
    "iptables": "/usr/sbin/iptables",
    "journalctl": "/usr/bin/journalctl",
    "nft": "/usr/sbin/nft",
    "rpm": "/usr/bin/rpm",
    "ss": "/usr/bin/ss",
    "sshd": "/usr/sbin/sshd",
    "stat": "/usr/bin/stat",
    "sysctl": "/usr/sbin/sysctl",
    "systemctl": "/usr/bin/systemctl",
    "test": "/usr/bin/test",
    "ufw": "/usr/sbin/ufw",
    "uname": "/usr/bin/uname",
}

_USER = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}\$?$")
_SUDOERS_SPECIAL = re.compile(r"([\\,:=])")


#: Without discovery, the allowlist targets Debian/Ubuntu, matching DEFAULT_TOOL_PATHS.
DEFAULT_FACTS = TargetFacts(distribution_id="debian")


def privileged_commands(rules: list[AuditRule], facts: TargetFacts | None = None) -> list[str]:
    facts = facts or DEFAULT_FACTS
    commands: list[str] = []
    for rule in rules:
        if rule.required_privilege not in {PrivilegeLevel.SUDO, PrivilegeLevel.ROOT}:
            continue
        for command in commands_for(rule, facts):
            if not facts.has_tool(program_of(command)):
                continue
            if command not in commands:
                commands.append(command)
    return commands


def _sudoers_command(command: str, tool_paths: dict[str, str]) -> str:
    argv = shlex.split(command)
    path = tool_paths.get(argv[0]) or DEFAULT_TOOL_PATHS.get(argv[0])
    if path is None:
        raise ValueError(f"no absolute path known for {argv[0]}")
    for argument in argv[1:]:
        if not argument or any(char.isspace() for char in argument):
            raise ValueError(f"argument cannot be expressed in sudoers: {argument!r}")
    return " ".join([path, *(_SUDOERS_SPECIAL.sub(r"\\\1", item) for item in argv[1:])])


def render_sudoers(
    user: str,
    commands: list[str],
    tool_paths: dict[str, str] | None = None,
    *,
    source: str = "defaults",
) -> str:
    if not _USER.match(user):
        raise ValueError(f"invalid user name for sudoers: {user!r}")
    if not commands:
        raise ValueError("the selected rules need no privileged commands")
    entries = [_sudoers_command(command, tool_paths or {}) for command in commands]
    body = ", \\\n    ".join(entries)
    return "\n".join(
        [
            f"# EGIDA {__version__} read-only audit allowlist for '{user}'.",
            f"# Tool paths: {source}. Review every line before installing.",
            "# Install: sudo visudo -f /etc/sudoers.d/egida-audit",
            "# Verify:  sudo visudo -cf /etc/sudoers.d/egida-audit",
            "# Only these exact commands and arguments may run as root without a password.",
            f"Cmnd_Alias {ALIAS} = {body}",
            f"Defaults!{ALIAS} !requiretty",
            f"{user} ALL=(root) NOPASSWD: {ALIAS}",
            "",
        ]
    )
