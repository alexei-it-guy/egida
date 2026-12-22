"""The shipped catalogue, end to end through discovery, on each supported family."""

from pathlib import Path

import pytest

from egida.core.models import AuditTarget, PrivilegeMode, ResultStatus, TargetKind
from egida.core.orchestrator import run_audit
from egida.execution.base import ExecutionResult
from egida.rules.catalogue import select_rules
from egida.rules.loader import load_rules
from egida.rules.profiles import rules_for_profile
from tests.fakes import FakeHost, ok

ROOT = Path(__file__).parents[2]
TARGET = AuditTarget(kind=TargetKind.SSH, host="srv", user="root")
RULES = rules_for_profile(ROOT / "profiles", "strict", load_rules(ROOT / "data" / "rules"))

ROCKY = (
    'ID="rocky"\nID_LIKE="rhel centos fedora"\nVERSION_ID="9.4"\nPRETTY_NAME="Rocky Linux 9.4"\n'
)
ALPINE = 'ID=alpine\nVERSION_ID=3.21.0\nPRETTY_NAME="Alpine Linux v3.21"\n'

NOT_RUNNING = ExecutionResult(command="", stdout="not running\n", return_code=252)
MISSING_FILE = ExecutionResult(command="", stderr="No such file or directory\n", return_code=1)
UNKNOWN_SYSCTL = ExecutionResult(command="", stderr="sysctl: cannot stat\n", return_code=255)

#: Effective sshd configuration of a stock Debian 12 / OpenSSH 9.2 server.
SSHD_T = (
    "permitrootlogin no\n"
    "passwordauthentication yes\n"
    "permitemptypasswords no\n"
    "maxauthtries 6\n"
    "x11forwarding yes\n"
    "ciphers chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,"
    "aes128-gcm@openssh.com,aes256-gcm@openssh.com\n"
    "macs umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,"
    "hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,"
    "umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1\n"
    "kexalgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,"
    "curve25519-sha256@libssh.org,ecdh-sha2-nistp256,diffie-hellman-group-exchange-sha256,"
    "diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,"
    "diffie-hellman-group14-sha256\n"
)

#: Kernel defaults of a stock Debian 12 host.
SYSCTL = {
    "kernel.randomize_va_space": "2",
    "kernel.dmesg_restrict": "1",
    "kernel.kptr_restrict": "0",
    "kernel.unprivileged_bpf_disabled": "2",
    "fs.suid_dumpable": "0",
    "fs.protected_symlinks": "1",
    "fs.protected_hardlinks": "1",
    "net.ipv4.conf.all.accept_redirects": "1",
    "net.ipv4.conf.all.accept_source_route": "0",
    "net.ipv4.tcp_syncookies": "1",
    "net.ipv4.ip_forward": "0",
}

INACTIVE = ExecutionResult(command="", stdout="inactive\n", return_code=3)
NO_UNIT = ExecutionResult(command="", stdout="inactive\n", return_code=4)
NO_SERVICE = ExecutionResult(
    command="", stderr=" * rc-service: service `x' does not exist\n", return_code=1
)
STARTED = ok(" * status: started\n")

#: Password ageing defaults shipped by Debian 12 and RHEL 9.
LOGIN_DEFS = (
    "# /etc/login.defs\nMAIL_DIR /var/mail\nPASS_MAX_DAYS\t99999\n"
    "PASS_MIN_DAYS\t0\nPASS_WARN_AGE\t7\nUID_MIN 1000\n"
)

COMMON = {
    **{f"sysctl -n {key}": ok(f"{value}\n") for key, value in SYSCTL.items()},
    "getent passwd": ok("root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n"),
    "getent group": ok("wheel:x:10:alice\n"),
    "stat -c %a -- /etc/shadow": ok("640\n"),
    "stat -c %a -- /etc/gshadow": ok("640\n"),
    "stat -c %a -- /etc/passwd": ok("644\n"),
    "stat -c %a -- /etc/group": ok("644\n"),
    "stat -c %a -- /etc/sudoers": ok("440\n"),
    "stat -c %a -- /etc/crontab": ok("644\n"),
    "stat -L -c %a -- /tmp": ok("1777\n"),
    "find / -xdev -type f -perm -0002": ok(""),
    "cat -- /etc/login.defs": ok(LOGIN_DEFS),
    # A Debian 12 server: timesyncd and a persistent journal, no syslog daemon.
    "systemctl is-active chronyd": NO_UNIT,
    "systemctl is-active chrony": NO_UNIT,
    "systemctl is-active ntpsec": NO_UNIT,
    "systemctl is-active ntpd": NO_UNIT,
    "systemctl is-active systemd-timesyncd": ok("active\n"),
    "systemctl is-active avahi-daemon": NO_UNIT,
    "systemctl is-active cups": NO_UNIT,
    "systemctl is-active rpcbind": NO_UNIT,
    "systemctl is-active rsyslog": NO_UNIT,
    "systemctl is-active syslog-ng": NO_UNIT,
    "test -d /var/log/journal": ok(""),
    "cat -- /etc/apt/apt.conf.d/20auto-upgrades": MISSING_FILE,
    # /tmp lives on the root filesystem; /dev/shm is a tmpfs without noexec.
    "findmnt -n -o TARGET,OPTIONS -T /tmp": ok("/      rw,relatime,errors=remount-ro\n"),
    "findmnt -n -o TARGET,OPTIONS -T /dev/shm": ok("/dev/shm rw,nosuid,nodev,inode64\n"),
    "stat -c %a -- /etc/ssh/sshd_config": ok("644\n"),
    "stat -c %a -- /etc/ssh/ssh_host_ed25519_key": ok("600\n"),
    "sshd -T": ok(SSHD_T),
}


async def _audit(os_release: str, tools: str, extra: dict[str, object]) -> dict[str, ResultStatus]:
    responses = dict(COMMON)
    responses.update(extra)  # type: ignore[arg-type]
    host = FakeHost(responses, uid=0, os_release=os_release, tools=tools)  # type: ignore[arg-type]
    report = await run_audit(
        TARGET, RULES, host, privilege_mode=PrivilegeMode.SUDO_ON_DEMAND, authorize=True
    )
    return {result.rule_id: result.status for result in report.results}


async def test_debian_family() -> None:
    tools = (
        "/usr/bin:\ncat\ndpkg-query\nfind\nfindmnt\ngetent\nss\nstat\nsystemctl\nsysctl\ntest\n"
        "/usr/sbin:\nsshd\nufw\n"
    )
    statuses = await _audit(
        'ID=debian\nVERSION_ID="12"\n',
        tools,
        {
            "ufw status": ok("Status: active\n"),
            "dpkg-query -W -f '${Status}' -- auditd": ok("install ok installed"),
            "dpkg-query -W -f '${Status}' -- openssh-server": ok("install ok installed"),
            "systemctl is-active auditd": ok("active\n"),
            "ss -lntu": ok("tcp LISTEN 0 128 0.0.0.0:22\n"),
        },
    )
    assert statuses == {
        "filesystem.shadow-permissions": ResultStatus.PASS,
        "filesystem.gshadow-permissions": ResultStatus.PASS,
        "filesystem.passwd-permissions": ResultStatus.PASS,
        "filesystem.group-permissions": ResultStatus.PASS,
        "filesystem.sudoers-permissions": ResultStatus.PASS,
        "filesystem.crontab-permissions": ResultStatus.FAIL,
        "filesystem.tmp-sticky": ResultStatus.PASS,
        "filesystem.world-writable-files": ResultStatus.PASS,
        "users.shadowed-passwords": ResultStatus.PASS,
        "users.password-max-days": ResultStatus.FAIL,
        "users.password-min-days": ResultStatus.FAIL,
        "users.password-warn-age": ResultStatus.PASS,
        "kernel.aslr-enabled": ResultStatus.PASS,
        "logging.audit-package-installed": ResultStatus.PASS,
        "logging.auditd-active": ResultStatus.PASS,
        "network.firewall-active": ResultStatus.PASS,
        "network.listening-ports": ResultStatus.MANUAL,
        "ssh.root-login-disabled": ResultStatus.PASS,
        "ssh.password-authentication-disabled": ResultStatus.FAIL,
        "ssh.openssh-server-package-installed": ResultStatus.PASS,
        "ssh.empty-passwords-disabled": ResultStatus.PASS,
        "ssh.max-auth-tries": ResultStatus.FAIL,
        "ssh.x11-forwarding-disabled": ResultStatus.FAIL,
        "ssh.weak-ciphers-disabled": ResultStatus.PASS,
        "ssh.weak-macs-disabled": ResultStatus.FAIL,
        "ssh.weak-kex-disabled": ResultStatus.PASS,
        "ssh.config-permissions": ResultStatus.FAIL,
        "ssh.host-key-permissions": ResultStatus.PASS,
        "kernel.dmesg-restricted": ResultStatus.PASS,
        "kernel.kptr-restricted": ResultStatus.FAIL,
        "kernel.unprivileged-bpf-disabled": ResultStatus.PASS,
        "kernel.suid-dumpable-disabled": ResultStatus.PASS,
        "kernel.protected-symlinks": ResultStatus.PASS,
        "kernel.protected-hardlinks": ResultStatus.PASS,
        "network.icmp-redirects-ignored": ResultStatus.FAIL,
        "network.source-routing-disabled": ResultStatus.PASS,
        "network.syn-cookies-enabled": ResultStatus.PASS,
        "network.ip-forwarding-disabled": ResultStatus.PASS,
        "users.uid-zero-accounts": ResultStatus.PASS,
        "users.privileged-groups": ResultStatus.MANUAL,
        "services.time-sync-active": ResultStatus.PASS,
        "services.avahi-disabled": ResultStatus.PASS,
        "services.cups-disabled": ResultStatus.PASS,
        "services.rpcbind-disabled": ResultStatus.PASS,
        "logging.persistent-system-log": ResultStatus.PASS,
        "updates.automatic-security-updates": ResultStatus.FAIL,
        "network.no-cleartext-services": ResultStatus.PASS,
        "filesystem.tmp-nosuid-nodev": ResultStatus.FAIL,
        "filesystem.tmp-noexec": ResultStatus.FAIL,
        "filesystem.dev-shm-nosuid-nodev": ResultStatus.PASS,
        "filesystem.dev-shm-noexec": ResultStatus.FAIL,
    }


async def test_rhel_family_uses_rpm_and_firewalld() -> None:
    tools = (
        "/usr/bin:\ncat\nfind\nfindmnt\nfirewall-cmd\ngetent\nrpm\nss\nstat\nsystemctl\ntest\n"
        "/usr/sbin:\nsshd\nsysctl\n"
    )
    statuses = await _audit(
        ROCKY,
        tools,
        {
            "firewall-cmd --state": NOT_RUNNING,
            "rpm -q -- audit": ok("audit-3.1.2-1.el9.x86_64\n"),
            "rpm -q -- openssh-server": ok("openssh-server-8.7p1\n"),
            "systemctl is-active auditd": ok("active\n"),
            "ss -lntu": ok(""),
            "systemctl is-active chronyd": ok("active\n"),
            "systemctl is-active rsyslog": ok("active\n"),
            "systemctl is-active dnf-automatic-install.timer": INACTIVE,
            "systemctl is-active dnf5-automatic.timer": NO_UNIT,
            "systemctl is-active dnf-automatic.timer": NO_UNIT,
            # RHEL ships /etc/shadow and /etc/gshadow with mode 000.
            "stat -c %a -- /etc/shadow": ok("0\n"),
            "stat -c %a -- /etc/gshadow": ok("0\n"),
            # RHEL keeps host keys at 0640 root:ssh_keys by design.
            "stat -c %a -- /etc/ssh/ssh_host_ed25519_key": ok("640\n"),
            # A kernel without the parameter: sysctl fails and /proc/sys has no file.
            "sysctl -n kernel.unprivileged_bpf_disabled": UNKNOWN_SYSCTL,
            "cat -- /proc/sys/kernel/unprivileged_bpf_disabled": MISSING_FILE,
            "sysctl -n net.ipv4.ip_forward": ok("1\n"),
        },
    )
    assert statuses["network.firewall-active"] == ResultStatus.FAIL
    assert statuses["logging.audit-package-installed"] == ResultStatus.PASS
    assert statuses["ssh.openssh-server-package-installed"] == ResultStatus.PASS
    assert statuses["ssh.host-key-permissions"] == ResultStatus.PASS
    assert statuses["filesystem.shadow-permissions"] == ResultStatus.PASS
    assert statuses["filesystem.gshadow-permissions"] == ResultStatus.PASS
    assert statuses["users.password-max-days"] == ResultStatus.FAIL
    assert statuses["services.time-sync-active"] == ResultStatus.PASS
    assert statuses["logging.persistent-system-log"] == ResultStatus.PASS
    assert statuses["updates.automatic-security-updates"] == ResultStatus.FAIL
    assert statuses["filesystem.tmp-nosuid-nodev"] == ResultStatus.FAIL
    assert statuses["filesystem.dev-shm-nosuid-nodev"] == ResultStatus.PASS
    assert statuses["kernel.unprivileged-bpf-disabled"] == ResultStatus.NOT_APPLICABLE
    assert statuses["network.ip-forwarding-disabled"] == ResultStatus.FAIL
    assert statuses["ssh.weak-macs-disabled"] == ResultStatus.FAIL


async def test_alpine_uses_apk_openrc_and_busybox_netstat() -> None:
    tools = (
        "/bin:\ncat\nfind\nnetstat\nstat\ntest\n/sbin:\napk\nrc-service\nsysctl\n"
        "/usr/bin:\ngetent\n/usr/sbin:\nsshd\nnft\n"
    )
    statuses = await _audit(
        ALPINE,
        tools,
        {
            "test -d /run/systemd/system": ok("").model_copy(update={"return_code": 1}),
            "test -d /run/openrc": ok(""),
            "nft list ruleset": ok(
                "table inet filter {\n chain input { type filter hook input priority 0; }\n}\n"
            ),
            "apk info --exists -- audit": ok("").model_copy(update={"return_code": 1}),
            "apk info --exists -- openssh-server": ok("openssh-server\n"),
            "rc-service auditd status": ok(
                " * rc-service: service `auditd' does not exist\n"
            ).model_copy(update={"return_code": 1}),
            "netstat -lntu": ok("tcp 0 0 0.0.0.0:22 0.0.0.0:* LISTEN\n"),
            # sshd -T fails (no host keys readable): rules fall back to sshd_config.
            "sshd -T": ExecutionResult(command="", stderr="sshd: no hostkeys\n", return_code=255),
            "cat -- /etc/ssh/sshd_config": ok("PermitRootLogin no\nAllowTcpForwarding no\n"),
            "stat -c %a -- /etc/ssh/sshd_config": ok("600\n"),
            "rc-service chronyd status": STARTED,
            "rc-service avahi-daemon status": NO_SERVICE,
            "rc-service cupsd status": NO_SERVICE,
            "rc-service rpcbind status": NO_SERVICE,
            "rc-service rsyslog status": NO_SERVICE,
            "rc-service syslog-ng status": NO_SERVICE,
            "rc-service syslog status": STARTED,
            # No findmnt in busybox: mount options come from /proc/mounts.
            "cat -- /proc/mounts": ok(
                "/dev/vda3 / ext4 rw,relatime 0 0\n"
                "devtmpfs /dev devtmpfs rw,nosuid,noexec,relatime,size=10240k 0 0\n"
                "shm /dev/shm tmpfs rw,nosuid,nodev,noexec,relatime 0 0\n"
            ),
            # Stock Alpine has no gshadow, sudo, /etc/crontab or login.defs.
            "stat -c %a -- /etc/gshadow": MISSING_FILE,
            "stat -c %a -- /etc/sudoers": MISSING_FILE,
            "stat -c %a -- /etc/crontab": MISSING_FILE,
            "cat -- /etc/login.defs": MISSING_FILE,
            # Busybox sysctl lacks the key, /proc/sys has it.
            "sysctl -n fs.suid_dumpable": UNKNOWN_SYSCTL,
            "cat -- /proc/sys/fs/suid_dumpable": ok("0\n"),
        },
    )
    assert statuses["network.firewall-active"] == ResultStatus.PASS
    assert statuses["logging.audit-package-installed"] == ResultStatus.FAIL
    assert statuses["logging.auditd-active"] == ResultStatus.FAIL
    assert statuses["network.listening-ports"] == ResultStatus.MANUAL
    assert statuses["ssh.root-login-disabled"] == ResultStatus.PASS
    # Unset options take their documented OpenSSH default.
    assert statuses["ssh.empty-passwords-disabled"] == ResultStatus.PASS
    assert statuses["ssh.x11-forwarding-disabled"] == ResultStatus.PASS
    assert statuses["ssh.max-auth-tries"] == ResultStatus.FAIL
    # Algorithm defaults depend on the OpenSSH version: review, never a guess.
    assert statuses["ssh.weak-ciphers-disabled"] == ResultStatus.MANUAL
    assert statuses["ssh.weak-macs-disabled"] == ResultStatus.MANUAL
    assert statuses["ssh.weak-kex-disabled"] == ResultStatus.MANUAL
    assert statuses["ssh.config-permissions"] == ResultStatus.PASS
    assert statuses["kernel.suid-dumpable-disabled"] == ResultStatus.PASS
    for rule in (
        "filesystem.gshadow-permissions",
        "filesystem.sudoers-permissions",
        "filesystem.crontab-permissions",
        "users.password-max-days",
        "users.password-min-days",
        "users.password-warn-age",
    ):
        assert statuses[rule] == ResultStatus.NOT_APPLICABLE, rule
    assert statuses["filesystem.world-writable-files"] == ResultStatus.PASS
    for rule in (
        "services.time-sync-active",
        "services.avahi-disabled",
        "services.cups-disabled",
        "services.rpcbind-disabled",
        "logging.persistent-system-log",
        "network.no-cleartext-services",
    ):
        assert statuses[rule] == ResultStatus.PASS, rule
    assert statuses["updates.automatic-security-updates"] == ResultStatus.NOT_APPLICABLE
    assert statuses["filesystem.dev-shm-nosuid-nodev"] == ResultStatus.PASS
    assert statuses["filesystem.dev-shm-noexec"] == ResultStatus.PASS
    # Without a /tmp line, /tmp is on the root filesystem: its options do not count.
    assert statuses["filesystem.tmp-nosuid-nodev"] == ResultStatus.FAIL
    assert statuses["filesystem.tmp-noexec"] == ResultStatus.FAIL


DEBIAN = 'ID=debian\nVERSION_ID="12"\n'
DEBIAN_TOOLS = (
    "/usr/bin:\ncat\nfind\nfindmnt\ngetent\nss\nstat\nsystemctl\nsysctl\ntest\n/usr/sbin:\nsshd\n"
)


async def test_group_readable_host_key_fails_outside_rhel() -> None:
    statuses = await _audit(
        DEBIAN, DEBIAN_TOOLS, {"stat -c %a -- /etc/ssh/ssh_host_ed25519_key": ok("640\n")}
    )
    assert statuses["ssh.host-key-permissions"] == ResultStatus.FAIL


async def test_hardened_sshd_passes_every_ssh_option_rule() -> None:
    hardened = (
        "permitrootlogin no\npasswordauthentication no\npermitemptypasswords no\n"
        "maxauthtries 3\nx11forwarding no\n"
        "ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com\n"
        "macs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com\n"
        "kexalgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256\n"
    )
    statuses = await _audit(DEBIAN, DEBIAN_TOOLS, {"sshd -T": ok(hardened)})
    ssh = {rule: status for rule, status in statuses.items() if rule.startswith("ssh.")}
    for rule in (
        "ssh.root-login-disabled",
        "ssh.password-authentication-disabled",
        "ssh.empty-passwords-disabled",
        "ssh.max-auth-tries",
        "ssh.x11-forwarding-disabled",
        "ssh.weak-ciphers-disabled",
        "ssh.weak-macs-disabled",
        "ssh.weak-kex-disabled",
    ):
        assert ssh[rule] == ResultStatus.PASS, rule


async def test_weak_algorithms_fail() -> None:
    weak = SSHD_T.replace("ciphers ", "ciphers aes256-cbc,").replace(
        "kexalgorithms ", "kexalgorithms diffie-hellman-group1-sha1,"
    )
    statuses = await _audit(DEBIAN, DEBIAN_TOOLS, {"sshd -T": ok(weak)})
    assert statuses["ssh.weak-ciphers-disabled"] == ResultStatus.FAIL
    assert statuses["ssh.weak-kex-disabled"] == ResultStatus.FAIL


async def test_no_sshd_makes_ssh_option_rules_not_applicable() -> None:
    statuses = await _audit(DEBIAN, "/usr/bin:\ncat\ngetent\nstat\nsysctl\n", {})
    for rule in ("ssh.max-auth-tries", "ssh.weak-ciphers-disabled", "ssh.x11-forwarding-disabled"):
        assert statuses[rule] == ResultStatus.NOT_APPLICABLE, rule


async def test_ip_forwarding_is_strict_only_and_flags_router_roles() -> None:
    recommended = {rule.id for rule in select_rules(ROOT, "recommended", None)}
    assert "network.ip-forwarding-disabled" not in recommended
    rule = next(r for r in RULES if r.id == "network.ip-forwarding-disabled")
    assert "router" in rule.conflicts_with_roles
    assert {r.id for r in select_rules(ROOT, "standard", None)} == {r.id for r in RULES}


async def test_world_writable_scan_gets_a_long_timeout_and_lists_files() -> None:
    responses = dict(COMMON)
    responses["find / -xdev -type f -perm -0002"] = ok("/opt/app/run.sh\n/srv/www/config.php\n")
    host = FakeHost(responses, uid=0, os_release=DEBIAN, tools=DEBIAN_TOOLS)  # type: ignore[arg-type]
    report = await run_audit(
        TARGET, RULES, host, privilege_mode=PrivilegeMode.SUDO_ON_DEMAND, authorize=True
    )
    result = next(r for r in report.results if r.rule_id == "filesystem.world-writable-files")
    assert result.status == ResultStatus.FAIL
    (timeout,) = [t for c, t in host.timeouts.items() if c.endswith("-perm -0002")]
    assert timeout == 120
    assert max(t for c, t in host.timeouts.items() if "-perm" not in c) < 120


async def test_world_writable_scan_is_not_run_without_authorization() -> None:
    host = FakeHost(dict(COMMON), uid=1000, os_release=DEBIAN, tools=DEBIAN_TOOLS)  # type: ignore[arg-type]
    report = await run_audit(TARGET, RULES, host, privilege_mode=PrivilegeMode.SUDO_ON_DEMAND)
    result = next(r for r in report.results if r.rule_id == "filesystem.world-writable-files")
    assert result.status == ResultStatus.NOT_CHECKED
    assert not any("-perm" in command for command in host.commands)


async def test_password_hash_in_passwd_fails_and_hardened_ageing_passes() -> None:
    statuses = await _audit(
        DEBIAN,
        DEBIAN_TOOLS,
        {
            "getent passwd": ok(
                "root:x:0:0:root:/root:/bin/sh\nold:$6$salt$hash:1001:1001::/:/bin/sh\n"
            ),
            "cat -- /etc/login.defs": ok("PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 14\n"),
            "stat -L -c %a -- /tmp": ok("777\n"),
        },
    )
    assert statuses["users.shadowed-passwords"] == ResultStatus.FAIL
    assert statuses["users.password-max-days"] == ResultStatus.PASS
    assert statuses["users.password-min-days"] == ResultStatus.PASS
    assert statuses["users.password-warn-age"] == ResultStatus.PASS
    assert statuses["filesystem.tmp-sticky"] == ResultStatus.FAIL


async def test_unset_password_ageing_takes_the_login_defaults() -> None:
    statuses = await _audit(DEBIAN, DEBIAN_TOOLS, {"cat -- /etc/login.defs": ok("UMASK 022\n")})
    assert statuses["users.password-max-days"] == ResultStatus.FAIL
    assert statuses["users.password-min-days"] == ResultStatus.FAIL


async def test_no_time_daemon_fails_with_the_timesyncd_note() -> None:
    responses = {**COMMON, "systemctl is-active systemd-timesyncd": INACTIVE}
    host = FakeHost(responses, uid=0, os_release=DEBIAN, tools=DEBIAN_TOOLS)  # type: ignore[arg-type]
    report = await run_audit(
        TARGET, RULES, host, privilege_mode=PrivilegeMode.SUDO_ON_DEMAND, authorize=True
    )
    result = next(r for r in report.results if r.rule_id == "services.time-sync-active")
    assert result.status == ResultStatus.FAIL
    assert "timesyncd" in (result.limitation or "")


async def test_chrony_counts_before_timesyncd() -> None:
    statuses = await _audit(
        DEBIAN,
        DEBIAN_TOOLS,
        {
            "systemctl is-active chrony": ok("active\n"),
            "systemctl is-active systemd-timesyncd": INACTIVE,
        },
    )
    assert statuses["services.time-sync-active"] == ResultStatus.PASS


async def test_unneeded_services_fail_when_running() -> None:
    statuses = await _audit(
        DEBIAN,
        DEBIAN_TOOLS,
        {
            "systemctl is-active avahi-daemon": ok("active\n"),
            "systemctl is-active cups": ok("active\n"),
            "systemctl is-active rpcbind": ok("active\n"),
        },
    )
    for rule in ("services.avahi-disabled", "services.cups-disabled", "services.rpcbind-disabled"):
        assert statuses[rule] == ResultStatus.FAIL, rule


async def test_volatile_journal_without_syslog_fails() -> None:
    failed = ExecutionResult(command="", return_code=1)
    statuses = await _audit(DEBIAN, DEBIAN_TOOLS, {"test -d /var/log/journal": failed})
    assert statuses["logging.persistent-system-log"] == ResultStatus.FAIL


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (
            'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n',
            ResultStatus.PASS,
        ),
        ('// APT::Periodic::Unattended-Upgrade "1";\n', ResultStatus.FAIL),
        ('APT::Periodic::Unattended-Upgrade "0";\n', ResultStatus.FAIL),
    ],
)
async def test_unattended_upgrades_must_be_enabled(content: str, expected: ResultStatus) -> None:
    path = "cat -- /etc/apt/apt.conf.d/20auto-upgrades"
    statuses = await _audit(DEBIAN, DEBIAN_TOOLS, {path: ok(content)})
    assert statuses["updates.automatic-security-updates"] == expected


async def test_dnf5_automatic_timer_counts_on_fedora() -> None:
    tools = (
        "/usr/bin:\ncat\nfind\ngetent\nrpm\nss\nstat\nsystemctl\ntest\n/usr/sbin:\nsshd\nsysctl\n"
    )
    statuses = await _audit(
        "ID=fedora\nVERSION_ID=41\n",
        tools,
        {
            "systemctl is-active dnf-automatic-install.timer": NO_UNIT,
            "systemctl is-active dnf5-automatic.timer": ok("active\n"),
        },
    )
    assert statuses["updates.automatic-security-updates"] == ResultStatus.PASS


@pytest.mark.parametrize(
    "listening",
    [
        "tcp LISTEN 0 32 0.0.0.0:21 0.0.0.0:*\n",
        "tcp LISTEN 0 128 [::]:23 [::]:*\n",
        "tcp LISTEN 0 64 10.0.0.5:513 0.0.0.0:*\n",
    ],
)
async def test_cleartext_listener_fails(listening: str) -> None:
    ss = ok("tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n" + listening)
    statuses = await _audit(DEBIAN, DEBIAN_TOOLS, {"ss -lntu": ss})
    assert statuses["network.no-cleartext-services"] == ResultStatus.FAIL


async def test_similar_ports_and_udp_are_not_cleartext_listeners() -> None:
    ss = ok(
        "tcp LISTEN 0 128 0.0.0.0:2121 0.0.0.0:*\n"
        "tcp LISTEN 0 128 0.0.0.0:8023 0.0.0.0:*\n"
        "udp UNCONN 0 0 0.0.0.0:513 0.0.0.0:*\n"
    )
    statuses = await _audit(DEBIAN, DEBIAN_TOOLS, {"ss -lntu": ss})
    assert statuses["network.no-cleartext-services"] == ResultStatus.PASS


async def test_separate_hardened_tmp_passes() -> None:
    tmp = ok("/tmp   rw,nosuid,nodev,noexec,size=1048576k,inode64\n")
    statuses = await _audit(DEBIAN, DEBIAN_TOOLS, {"findmnt -n -o TARGET,OPTIONS -T /tmp": tmp})
    assert statuses["filesystem.tmp-nosuid-nodev"] == ResultStatus.PASS
    assert statuses["filesystem.tmp-noexec"] == ResultStatus.PASS


@pytest.mark.parametrize(
    "options",
    [
        "/tmp rw,nodev,relatime\n",  # nosuid missing
        "/tmp rw,nosuid,relatime\n",  # nodev missing
        "/ rw,nosuid,nodev,noexec\n",  # options of the root filesystem
        "/tmpfs rw,nosuid,nodev\n",  # another mount point
    ],
)
async def test_tmp_needs_its_own_mount_with_both_options(options: str) -> None:
    statuses = await _audit(
        DEBIAN, DEBIAN_TOOLS, {"findmnt -n -o TARGET,OPTIONS -T /tmp": ok(options)}
    )
    assert statuses["filesystem.tmp-nosuid-nodev"] == ResultStatus.FAIL


async def test_mount_options_fall_back_to_proc_mounts_without_findmnt() -> None:
    tools = DEBIAN_TOOLS.replace("findmnt\n", "")
    mounts = ok(
        "/dev/sda1 / ext4 rw,relatime 0 0\n"
        "tmpfs /tmp tmpfs rw,nosuid,nodev,noexec 0 0\n"
        "tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n"
    )
    statuses = await _audit(DEBIAN, tools, {"cat -- /proc/mounts": mounts})
    assert statuses["filesystem.tmp-nosuid-nodev"] == ResultStatus.PASS
    assert statuses["filesystem.tmp-noexec"] == ResultStatus.PASS
    assert statuses["filesystem.dev-shm-nosuid-nodev"] == ResultStatus.PASS
    assert statuses["filesystem.dev-shm-noexec"] == ResultStatus.FAIL


async def test_no_firewall_tool_at_all_needs_a_human_not_an_error() -> None:
    # An unprivileged Alpine LXC container: neither nft nor iptables is installed.
    tools = "/bin:\ncat\nfind\nnetstat\nstat\ntest\n/sbin:\napk\nrc-service\nsysctl\n"
    statuses = await _audit(ALPINE, tools, {})
    assert statuses["network.firewall-active"] == ResultStatus.MANUAL


async def test_a_scan_that_cannot_read_everything_is_manual() -> None:
    denied = ExecutionResult(
        command="",
        stdout="/srv/shared/upload.sh\n",
        stderr="find: /lost+found: Permission denied\n",
        return_code=1,
    )
    host = FakeHost(
        {**COMMON, "find / -xdev -type f -perm -0002": denied},
        uid=0,
        os_release=DEBIAN,
        tools=DEBIAN_TOOLS,
    )  # type: ignore[arg-type]
    report = await run_audit(
        TARGET, RULES, host, privilege_mode=PrivilegeMode.SUDO_ON_DEMAND, authorize=True
    )
    result = next(r for r in report.results if r.rule_id == "filesystem.world-writable-files")
    assert result.status == ResultStatus.MANUAL
    assert "/srv/shared/upload.sh" in result.evidence
    assert "/lost+found: Permission denied" in (result.limitation or "")
