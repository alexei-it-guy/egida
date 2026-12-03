"""Load and validate the rule catalogue (schema v2).

Every problem is reported when the catalogue is loaded, never on a target: an unknown
parser or operator, an invalid regex, or a command outside the read-only whitelist makes
the whole catalogue fail with the file and rule that caused it.
"""

import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from egida.core.exceptions import RuleValidationError
from egida.core.models import AuditRule, Check
from egida.rules.expect import OPERATORS, REGEX_OPERATORS
from egida.rules.parsers import PARSERS
from egida.rules.whitelist import is_allowed

SCHEMA_VERSION = 2


def validate_check(rule_id: str, check: Check) -> None:
    for item in check.chain():
        if not is_allowed(item.command):
            raise RuleValidationError(
                f"{rule_id}: command is not in the read-only whitelist: {item.command!r}"
            )
        if item.parse not in PARSERS:
            raise RuleValidationError(f"{rule_id}: unknown parser {item.parse!r}")
        expect = item.expect
        if expect is None:
            continue
        if expect.operator not in OPERATORS:
            raise RuleValidationError(f"{rule_id}: unknown operator {expect.operator!r}")
        if expect.key is not None and item.parse != "key_value":
            raise RuleValidationError(f"{rule_id}: expect.key requires parse: key_value")
        if (expect.where is not None or expect.field is not None) and item.parse != "table":
            raise RuleValidationError(f"{rule_id}: expect.where/field require parse: table")
        if item.parse == "table" and not item.args.get("columns"):
            raise RuleValidationError(f"{rule_id}: parse: table requires args.columns")
        if expect.operator in REGEX_OPERATORS:
            patterns = expect.value if isinstance(expect.value, list) else [expect.value]
            for pattern in patterns:
                try:
                    re.compile(str(pattern))
                except re.error as exc:
                    raise RuleValidationError(
                        f"{rule_id}: invalid regex pattern {pattern!r}: {exc}"
                    ) from exc


def validate_rule(rule: AuditRule) -> AuditRule:
    for check in rule.check:
        validate_check(rule.id, check)
    return rule


def _entries(path: Path) -> list[Any]:
    raw: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
    if raw is None:
        return []
    if isinstance(raw, list):
        return raw
    if isinstance(raw, dict):
        version = raw.get("schema", SCHEMA_VERSION)
        if version != SCHEMA_VERSION:
            raise RuleValidationError(f"{path}: unsupported rule schema {version}")
        entries = raw.get("rules", [])
        if isinstance(entries, list):
            return entries
    raise RuleValidationError(f"{path}: expected a list of rules")


def load_rules(directory: Path) -> list[AuditRule]:
    rules: list[AuditRule] = []
    seen: dict[str, Path] = {}
    for path in sorted(directory.rglob("*.yaml")):
        for item in _entries(path):
            try:
                rule = validate_rule(AuditRule.model_validate(item))
            except ValidationError as exc:
                rule_id = item.get("id", "?") if isinstance(item, dict) else "?"
                raise RuleValidationError(f"{path}: rule {rule_id}: {exc}") from exc
            except RuleValidationError as exc:
                raise RuleValidationError(f"{path}: {exc}") from exc
            if rule.id in seen:
                raise RuleValidationError(
                    f"{path}: duplicate rule id {rule.id} (also in {seen[rule.id]})"
                )
            seen[rule.id] = path
            rules.append(rule)
    return rules
