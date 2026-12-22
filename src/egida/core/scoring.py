"""The 0-100 hardening score of an audit.

Only automatic verdicts count: a PASS earns its severity weight and a FAIL earns nothing.
MANUAL, NOT_APPLICABLE, NOT_CHECKED, WARNING and ERROR results are left out, so a score
must always be shown next to the audit coverage it was computed from.
"""

from collections.abc import Iterable

from egida.core.models import AuditResult, AuditRule, ResultStatus

SCORED_STATUSES = frozenset({ResultStatus.PASS, ResultStatus.FAIL})


def compute_score(rules: Iterable[AuditRule], results: Iterable[AuditResult]) -> int | None:
    """Weighted share of passed controls, or None when nothing could be scored."""
    weights = {rule.id: rule.severity.weight for rule in rules}
    earned = possible = 0
    for result in results:
        weight = weights.get(result.rule_id)
        if weight is None or result.status not in SCORED_STATUSES:
            continue
        possible += weight
        if result.status == ResultStatus.PASS:
            earned += weight
    if possible == 0:
        return None
    return round(100 * earned / possible)
