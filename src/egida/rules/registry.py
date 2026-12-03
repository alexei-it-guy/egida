from egida.core.models import AuditRule


class RuleRegistry:
    def __init__(self, rules: list[AuditRule]) -> None:
        self._rules = {rule.id: rule for rule in rules}

    def all(self) -> list[AuditRule]:
        return list(self._rules.values())

    def get(self, rule_id: str) -> AuditRule:
        return self._rules[rule_id]
