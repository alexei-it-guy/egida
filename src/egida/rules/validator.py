from egida.core.models import AuditRule
from egida.rules.loader import ALLOWED_CHECKS


def validate_rule(rule: AuditRule) -> AuditRule:
    if rule.check_type not in ALLOWED_CHECKS:
        raise ValueError(f"unsupported check type: {rule.check_type}")
    return rule
