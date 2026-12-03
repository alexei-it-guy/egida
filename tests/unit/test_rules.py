from pathlib import Path

from egida.rules.loader import load_rules


def test_example_rules_load() -> None:
    rules = load_rules(Path(__file__).parents[2] / "data" / "rules")
    assert {rule.id for rule in rules} >= {"kernel.aslr-enabled", "ssh.root-login-disabled"}


def test_structured_privilege_rule_shape_loads(tmp_path: Path) -> None:
    rule_file = tmp_path / "rule.yaml"
    rule_file.write_text(
        "rules:\n"
        "  - id: PAM-001\n"
        "    title: PAM metadata\n"
        "    category: authentication\n"
        "    severity: high\n"
        "    required_privilege: SUDO\n"
        "    platforms: [ubuntu]\n"
        "    check:\n"
        "      type: file_permissions\n"
        "      path: /etc/pam.d/common-auth\n"
        "      expected: ['644']\n"
        "    remediation:\n"
        "      description: Review PAM policy.\n",
        encoding="utf-8",
    )
    rule = load_rules(tmp_path)[0]
    assert rule.id == "PAM-001"
    assert rule.required_privilege.value == "SUDO"
    assert rule.parameters["path"] == "/etc/pam.d/common-auth"


def test_typed_operator_loads_from_structured_check(tmp_path: Path) -> None:
    rule_file = tmp_path / "rule.yaml"
    rule_file.write_text(
        "rules:\n"
        "  - id: TEST-001\n"
        "    title: Numeric threshold\n"
        "    category: kernel\n"
        "    severity: medium\n"
        "    check:\n"
        "      type: sysctl_value\n"
        "      key: vm.swappiness\n"
        "      operator: numeric_gte\n"
        "      expected: [10]\n",
        encoding="utf-8",
    )
    rule = load_rules(tmp_path)[0]
    assert rule.operator == "numeric_gte"
    assert rule.parameters["key"] == "vm.swappiness"


def test_collection_rule_requires_a_trusted_source(tmp_path: Path) -> None:
    rule_file = tmp_path / "rule.yaml"
    rule_file.write_text(
        "rules:\n"
        "  - id: TEST-002\n"
        "    title: Collection\n"
        "    category: system\n"
        "    severity: low\n"
        "    check_type: collection\n"
        "    parameters: {}\n",
        encoding="utf-8",
    )
    try:
        load_rules(tmp_path)
    except ValueError as exc:
        assert "collection requires command_key or path" in str(exc)
    else:
        raise AssertionError("collection rule without a trusted source was accepted")
