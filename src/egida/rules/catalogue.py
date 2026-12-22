"""Locate the rule catalogue and select the rules of a profile, for the CLI and the TUI."""

from collections.abc import Iterable
from pathlib import Path

from egida.core.exceptions import EgidaError
from egida.core.models import AuditRule
from egida.rules.loader import load_rules
from egida.rules.profiles import available_profiles, rules_for_profile

PACKAGE_DATA = Path(__file__).parents[1] / "_data"
"""Where an installed wheel keeps ``data/rules``, ``profiles`` and ``templates``."""


def find_project_root(candidates: Iterable[Path] | None = None) -> Path:
    """The directory holding ``data/rules`` and ``profiles``.

    The cwd, then the source tree, then the data an installed wheel carries.
    """
    for candidate in candidates or (Path.cwd(), Path(__file__).parents[3], PACKAGE_DATA):
        if (candidate / "data" / "rules").is_dir() and (candidate / "profiles").is_dir():
            return candidate
    raise EgidaError("project data directory was not found")


def profile_names(root: Path) -> list[str]:
    return available_profiles(root / "profiles")


def select_rules(root: Path, profile: str, modules: str | None = None) -> list[AuditRule]:
    """Rules of ``profile``, optionally limited to comma-separated categories.

    Raises RuleValidationError for an invalid catalogue or an unknown profile.
    """
    rules = load_rules(root / "data" / "rules")
    selected = rules_for_profile(root / "profiles", profile, rules)
    if modules:
        requested = {item.strip() for item in modules.split(",") if item.strip()}
        selected = [rule for rule in selected if rule.category in requested]
    return selected
