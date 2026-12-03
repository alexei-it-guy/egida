"""Fixed commands used outside the rule catalogue (target discovery).

Rule commands live in :mod:`egida.rules.whitelist`; these discovery commands are fixed
strings with no parameters.
"""

from egida.rules.whitelist import WHITELIST

TOOL_DIRECTORIES = ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin")

# Discovery commands run once, unprivileged, before any rule.
DISCOVERY_COMMANDS = {
    "uid": "id -u",
    "user": "id -un",
    "os_release": "cat -- /etc/os-release",
    "kernel": "uname -r",
    "architecture": "uname -m",
    "hostname": "uname -n",
    "tool_inventory": "ls -1 -- " + " ".join(TOOL_DIRECTORIES),
    "systemd_runtime": "test -d /run/systemd/system",
    "openrc_runtime": "test -d /run/openrc",
    "virtualization": "systemd-detect-virt",
}

# Tools whose presence is recorded in the target facts and checked before running a rule:
# every program of the whitelist plus a few that describe the host.
KNOWN_TOOLS = frozenset(
    {spec.program for spec in WHITELIST}
    | {
        "apk",
        "dnf",
        "doas",
        "dpkg-query",
        "journalctl",
        "rpm",
        "sudo",
        "systemd-detect-virt",
        "yum",
    }
)
