from pathlib import Path

import pytest

from egida.core.exceptions import EgidaError, RuleValidationError
from egida.core.inventory import parse_inventory
from egida.rules.catalogue import find_project_root, profile_names, select_rules

ROOT = Path(__file__).parents[2]


def test_project_root_is_found_and_missing_data_is_reported(tmp_path: Path) -> None:
    assert find_project_root([tmp_path, ROOT]) == ROOT
    with pytest.raises(EgidaError, match="not found"):
        find_project_root([tmp_path])


def test_select_rules_filters_profile_and_categories() -> None:
    assert "recommended" in profile_names(ROOT)
    ssh_only = select_rules(ROOT, "recommended", "ssh, ")
    assert ssh_only
    assert {rule.category for rule in ssh_only} == {"ssh"}
    with pytest.raises(RuleValidationError, match="unknown profile"):
        select_rules(ROOT, "no-such-profile")


def test_parse_inventory_accepts_lists_and_targets_key() -> None:
    bare = parse_inventory("- {user: a, host: web01}\n")
    wrapped = parse_inventory("targets:\n  - {user: a, host: web02, port: 2222}\n")
    assert bare[0].host == "web01"
    assert wrapped[0].port == 2222


@pytest.mark.parametrize(
    "text",
    ["targets: web01\n", "- web01\n", "- {host: web01}\n", "targets: [\n"],
)
def test_parse_inventory_rejects_invalid_documents(text: str) -> None:
    with pytest.raises(ValueError):
        parse_inventory(text)
