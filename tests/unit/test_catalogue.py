"""The shipped catalogue, end to end through discovery, on each supported family."""

from pathlib import Path

from egida.core.models import AuditTarget, PrivilegeMode, ResultStatus, TargetKind
from egida.core.orchestrator import run_audit
from egida.execution.base import ExecutionResult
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

COMMON = {
    "sysctl -n kernel.randomize_va_space": ok("2\n"),
    "getent passwd": ok("root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n"),
    "getent group": ok("wheel:x:10:alice\n"),
    "stat -c %a -- /etc/shadow": ok("640\n"),
    "sshd -T": ok("permitrootlogin no\npasswordauthentication yes\n"),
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
        },
    )
    assert statuses["network.firewall-active"] == ResultStatus.FAIL
    assert statuses["logging.audit-package-installed"] == ResultStatus.PASS
    assert statuses["ssh.openssh-server-package-installed"] == ResultStatus.PASS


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
        },
    )
    assert statuses["network.firewall-active"] == ResultStatus.PASS
    assert statuses["logging.audit-package-installed"] == ResultStatus.FAIL
    assert statuses["logging.auditd-active"] == ResultStatus.FAIL
    assert statuses["network.listening-ports"] == ResultStatus.MANUAL
    assert statuses["ssh.root-login-disabled"] == ResultStatus.PASS
