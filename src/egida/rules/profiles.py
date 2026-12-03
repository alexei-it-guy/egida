"""Profiles: named selections of catalogue rules.

A profile file may list rule ids (``rules``), select every rule tagged with a profile
name in its own ``profiles`` field (``select``), and inherit another profile
(``extends``).
"""

from pathlib import Path
from typing import Any

import yaml

from egida.core.exceptions import RuleValidationError
from egida.core.models import AuditRule


def _read(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise RuleValidationError(f"unknown profile: {path.stem}")
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise RuleValidationError(f"{path}: a profile must be a mapping")
    return raw


def profile_rule_ids(directory: Path, name: str, rules: list[AuditRule]) -> set[str]:
    ids: set[str] = set()
    seen: set[str] = set()
    current: str | None = name
    while current is not None:
        if current in seen:
            raise RuleValidationError(f"profile inheritance loop at {current}")
        seen.add(current)
        raw = _read(directory / f"{current}.yaml")
        ids.update(str(item) for item in raw.get("rules", []))
        selected = raw.get("select")
        if selected is not None:
            tag = str(selected)
            ids.update(rule.id for rule in rules if tag in rule.profiles)
        parent = raw.get("extends")
        current = str(parent) if parent is not None else None
    unknown = ids - {rule.id for rule in rules}
    if unknown:
        raise RuleValidationError(f"profile {name} names unknown rules: {sorted(unknown)}")
    return ids


def rules_for_profile(directory: Path, name: str, rules: list[AuditRule]) -> list[AuditRule]:
    ids = profile_rule_ids(directory, name, rules)
    return [rule for rule in rules if rule.id in ids]


def available_profiles(directory: Path) -> list[str]:
    return sorted(path.stem for path in directory.glob("*.yaml"))
