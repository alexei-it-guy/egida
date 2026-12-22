from pathlib import Path

import pytest

from egida.core.exceptions import RuleValidationError
from egida.rules.loader import load_rules
from egida.rules.profiles import rules_for_profile

ROOT = Path(__file__).parents[2]

RULE = """
schema: 2
rules:
  - id: x.rule
    title: x
    category: x
    severity: high
    check:
      command: {command}
      parse: {parse}
      expect: {expect}
"""


def _write(
    tmp_path: Path,
    command: str = "uname -r",
    parse: str = "raw",
    expect: str = "{operator: equals, value: x}",
) -> Path:
    (tmp_path / "rules.yaml").write_text(
        RULE.format(command=command, parse=parse, expect=expect), encoding="utf-8"
    )
    return tmp_path


def test_catalogue_loads_and_every_profile_resolves() -> None:
    rules = load_rules(ROOT / "data" / "rules")
    assert len(rules) >= 11
    for profile in ("essential", "recommended", "strict", "basic", "standard"):
        assert rules_for_profile(ROOT / "profiles", profile, rules)
    essential = {rule.id for rule in rules_for_profile(ROOT / "profiles", "essential", rules)}
    recommended = {rule.id for rule in rules_for_profile(ROOT / "profiles", "recommended", rules)}
    assert essential < recommended


def test_valid_rule_loads(tmp_path: Path) -> None:
    assert load_rules(_write(tmp_path))[0].id == "x.rule"


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"command": "'rm -rf /'"}, "whitelist"),
        ({"parse": "eval"}, "unknown parser"),
        ({"expect": "{operator: approximately, value: x}"}, "unknown operator"),
        ({"expect": "{operator: regex, value: '('}"}, "invalid regex"),
        ({"expect": "{key: x, operator: equals, value: x}"}, "key_value"),
        ({"parse": "table", "expect": "{operator: empty}"}, "columns"),
    ],
)
def test_invalid_rules_fail_at_load_time(
    tmp_path: Path, kwargs: dict[str, str], message: str
) -> None:
    with pytest.raises(RuleValidationError, match=message):
        load_rules(_write(tmp_path, **kwargs))


def test_unknown_fields_and_missing_expect_are_rejected(tmp_path: Path) -> None:
    (tmp_path / "a.yaml").write_text(
        "rules:\n  - {id: a.b, title: t, category: c, severity: high, check_type: shell,\n"
        "     check: {command: uname -r, collect: true}}\n",
        encoding="utf-8",
    )
    with pytest.raises(RuleValidationError, match="check_type"):
        load_rules(tmp_path)
    (tmp_path / "a.yaml").write_text(
        "rules:\n  - {id: a.b, title: t, category: c, severity: high,\n"
        "     check: {command: uname -r}}\n",
        encoding="utf-8",
    )
    with pytest.raises(RuleValidationError, match="expect"):
        load_rules(tmp_path)


@pytest.mark.parametrize("timeout", ["0", "301", "-5"])
def test_check_timeout_is_bounded(tmp_path: Path, timeout: str) -> None:
    (tmp_path / "a.yaml").write_text(
        "rules:\n  - {id: a.b, title: t, category: c, severity: high,\n"
        f"     check: {{command: uname -r, collect: true, timeout: {timeout}}}}}\n",
        encoding="utf-8",
    )
    with pytest.raises(RuleValidationError, match="timeout"):
        load_rules(tmp_path)


def test_duplicate_ids_are_rejected(tmp_path: Path) -> None:
    _write(tmp_path)
    (tmp_path / "copy.yaml").write_text((tmp_path / "rules.yaml").read_text(), encoding="utf-8")
    with pytest.raises(RuleValidationError, match="duplicate"):
        load_rules(tmp_path)


def test_unknown_schema_is_rejected(tmp_path: Path) -> None:
    (tmp_path / "old.yaml").write_text("schema: 1\nrules: []\n", encoding="utf-8")
    with pytest.raises(RuleValidationError, match="schema"):
        load_rules(tmp_path)
