"""Trusted command identifiers shared by execution handlers.

Every entry is a fixed, read-only command. Rules may reference these keys but never supply
their own executable, arguments, or shell syntax.
"""

TOOL_DIRECTORIES = ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin")

TRUSTED_COMMANDS = {
    "aslr": "cat /proc/sys/kernel/randomize_va_space",
    "auditd": "systemctl is-active auditd",
    "kernel": "uname -r",
    "firewall_ufw": "ufw status",
    "firewall_nft": "nft list ruleset",
    "firewall_iptables": "iptables -S",
    "listening_ports": "ss -lntu",
    "listening_ports_netstat": "netstat -lntu",
    "passwd_database": "getent passwd",
    "group_database": "getent group",
    "ssh_config_effective": "sshd -T",
    "ssh_config_file": "cat -- /etc/ssh/sshd_config",
}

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
    "virtualization": "systemd-detect-virt",
}

# Tools whose presence is recorded in the target facts and checked before running handlers.
KNOWN_TOOLS = frozenset(
    {
        "apk",
        "auditctl",
        "cat",
        "dnf",
        "dpkg-query",
        "getent",
        "id",
        "iptables",
        "journalctl",
        "netstat",
        "nft",
        "rpm",
        "ss",
        "sshd",
        "stat",
        "sudo",
        "sysctl",
        "systemctl",
        "systemd-detect-virt",
        "test",
        "ufw",
        "uname",
        "yum",
    }
)


def executable_of(command: str) -> str:
    """Return the program name of a trusted command (its first token)."""
    return command.split(maxsplit=1)[0]
