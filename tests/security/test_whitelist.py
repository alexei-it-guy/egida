"""The read-only whitelist is the audit's safety boundary."""

import pytest

from egida.rules.whitelist import is_allowed


@pytest.mark.parametrize(
    "command",
    [
        "cat -- /etc/ssh/sshd_config",
        "stat -c %a -- /etc/shadow",
        "sysctl -n net.ipv4.conf.all.rp_filter",
        "systemctl is-active auditd",
        "dpkg-query -W -f ${Status} -- openssh-server",
        "find / -xdev -type f -perm -4000",
        "findmnt -n -o OPTIONS -T /tmp",
    ],
)
def test_read_only_commands_are_allowed(command: str) -> None:
    assert is_allowed(command)


@pytest.mark.parametrize(
    "command",
    [
        "rm -rf /",
        "cat /etc/passwd",  # missing '--'
        "cat -- /etc/shadow",  # secret content
        "cat -- /etc/gshadow",
        "cat -- /etc/ssh/ssh_host_ed25519_key",
        "cat -- /home/alice/.ssh/id_ed25519",
        "cat -- /etc/../etc/shadow",
        "cat -- relative/path",
        "cat -- /etc/passwd; reboot",
        "cat -- /etc/passwd | sh",
        "cat -- $(reboot)",
        "find / -xdev -type f -perm -4000 -delete",
        "find / -exec rm {} ;",
        "sysctl -w kernel.randomize_va_space=0",
        "systemctl stop sshd",
        "stat -c %n%s -- /etc/passwd",
        "sh -c 'cat /etc/passwd'",
        "cat -- '/etc/pass wd'",
        "",
        "cat -- 'unterminated",
    ],
)
def test_anything_else_is_rejected(command: str) -> None:
    assert not is_allowed(command)
