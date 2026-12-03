from pathlib import Path

import yaml

from egida.core.models import TargetFacts
from egida.rules.loader import load_rules

ROOT = Path(__file__).parents[2]


def test_alpine_standard_profile_includes_apk_package_rule() -> None:
    rules = {rule.id: rule for rule in load_rules(ROOT / "data" / "rules")}
    profile = yaml.safe_load(
        (ROOT / "profiles" / "standard.yaml").read_text(encoding="utf-8")
    )
    facts = TargetFacts(distribution_id="alpine", distribution_like=["alpine"])
    rule_id = "ssh.openssh-server-package-installed"

    assert rule_id in profile["rules"]
    assert facts.matches_distribution(rules[rule_id].supported_distributions) is True
