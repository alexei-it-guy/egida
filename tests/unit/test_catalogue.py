"""The shipped catalogue, end to end through discovery, on each supported family."""

from pathlib import Path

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

COMMON = {
    **{f"sysctl -n {key}": ok(f"{value}\n") for key, value in SYSCTL.items()},
    "getent passwd": ok("root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n"),
    "getent group": ok("wheel:x:10:alice\n"),
    "stat -c %a -- /etc/shadow": ok("640\n"),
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
        "/usr/bin:\ncat\ndpkg-query\ngetent\nss\nstat\nsystemctl\nsysctl\n/usr/sbin:\nsshd\nufw\n"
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
    }


async def test_rhel_family_uses_rpm_and_firewalld() -> None:
    tools = (
        "/usr/bin:\ncat\nfirewall-cmd\ngetent\nrpm\nss\nstat\nsystemctl\n/usr/sbin:\nsshd\nsysctl\n"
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
    assert statuses["kernel.unprivileged-bpf-disabled"] == ResultStatus.NOT_APPLICABLE
    assert statuses["network.ip-forwarding-disabled"] == ResultStatus.FAIL
    assert statuses["ssh.weak-macs-disabled"] == ResultStatus.FAIL


async def test_alpine_uses_apk_openrc_and_busybox_netstat() -> None:
    tools = (
        "/bin:\ncat\nnetstat\nstat\n/sbin:\napk\nrc-service\nsysctl\n"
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


DEBIAN = 'ID=debian\nVERSION_ID="12"\n'
DEBIAN_TOOLS = "/usr/bin:\ncat\ngetent\nstat\nsysctl\n/usr/sbin:\nsshd\n"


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
