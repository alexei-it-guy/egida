from pathlib import Path

import yaml

from egida.core.engine import evaluate
from egida.core.models import AuditRule, ResultStatus, TargetFacts
from egida.execution.base import ExecutionResult, Executor
from egida.rules.loader import load_rules

ROOT = Path(__file__).parents[2]


class OneShot(Executor):
    def __init__(self, stdout: str, return_code: int = 0) -> None:
        self.stdout = stdout
        self.return_code = return_code
        self.commands: list[str] = []

    def run(self, command: str, *, timeout: float = 10.0) -> ExecutionResult:
        self.commands.append(command)
        return ExecutionResult(command=command, stdout=self.stdout,
                               return_code=self.return_code)


def _rules_by_id() -> dict[str, AuditRule]:
    return {rule.id: rule for rule in load_rules(ROOT / "data" / "rules")}


def _standard_profile_ids() -> set[str]:
    profile = yaml.safe_load(
        (ROOT / "profiles" / "standard.yaml").read_text(encoding="utf-8")
    )
    return set(profile["rules"])


def test_fedora_standard_profile_selects_rpm_controls() -> None:
    rules = _rules_by_id()
    profile_ids = _standard_profile_ids()
    fedora = TargetFacts(distribution_id="fedora", distribution_like=["fedora"])
    rocky = TargetFacts(distribution_id="rocky", distribution_like=["rhel", "fedora"])
    required = {
        "ssh.root-login-disabled",
        "kernel.aslr-enabled",
        "users.uid-zero-accounts",
        "network.firewalld-active",
        "network.listening-ports",
        "logging.audit-package-installed",
    }

    assert required <= profile_ids
    assert all(fedora.matches_distribution(rules[rule_id].supported_distributions) is True
               for rule_id in required)
    assert all(rocky.matches_distribution(rules[rule_id].supported_distributions) is True
               for rule_id in required)


def test_rpm_audit_package_rule_uses_rpm_query() -> None:
    rule = _rules_by_id()["logging.audit-package-installed"]
    executor = OneShot("audit-4.0-1.fc43.x86_64\n")
    facts = TargetFacts(
        distribution_id="fedora",
        package_manager="rpm",
        tools_probed=True,
        available_tools=["rpm"],
    )

    result = evaluate(rule, executor, facts=facts)

    assert result.status == ResultStatus.PASS
    assert executor.commands == ["rpm -q -- audit"]


def test_firewalld_rule_checks_service_status() -> None:
    rule = _rules_by_id()["network.firewalld-active"]
    executor = OneShot("active\n")
    facts = TargetFacts(distribution_id="fedora", init_system="systemd",
                        tools_probed=True, available_tools=["systemctl"])

    result = evaluate(rule, executor, facts=facts)

    assert result.status == ResultStatus.PASS
    assert executor.commands == ["systemctl is-active firewalld"]


def test_fedora_shadow_metadata_accepts_mode_without_permissions() -> None:
    rule = _rules_by_id()["filesystem.shadow-metadata"]
    executor = OneShot("0\n")
    facts = TargetFacts(distribution_id="fedora", tools_probed=True,
                        available_tools=["stat"])

    result = evaluate(rule, executor, facts=facts)

    assert result.status == ResultStatus.PASS
    assert executor.commands == ["stat -c %a -- /etc/shadow"]


def test_service_status_is_not_applicable_without_systemd() -> None:
    rule = _rules_by_id()["network.firewalld-active"]
    executor = OneShot("active\n")
    facts = TargetFacts(distribution_id="fedora", init_system="other",
                        tools_probed=True, available_tools=["systemctl"])

    result = evaluate(rule, executor, facts=facts)

    assert result.status == ResultStatus.NOT_APPLICABLE
    assert result.limitation == "service status requires systemd"
    assert executor.commands == []
