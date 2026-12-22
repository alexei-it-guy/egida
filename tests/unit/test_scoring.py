from egida.core.models import AuditResult, ResultStatus
from egida.core.scoring import compute_score
from tests.fakes import make_rule


def _result(rule_id: str, status: ResultStatus) -> AuditResult:
    return AuditResult(rule_id=rule_id, status=status)


def test_score_weights_passed_controls_by_severity() -> None:
    rules = [
        make_rule("a.critical", severity="critical"),
        make_rule("b.low", severity="low"),
    ]
    results = [_result("a.critical", ResultStatus.PASS), _result("b.low", ResultStatus.FAIL)]
    assert compute_score(rules, results) == round(100 * 10 / 11)


def test_only_automatic_verdicts_count() -> None:
    rules = [make_rule(f"r.{status.value.lower()}") for status in ResultStatus]
    results = [_result(f"r.{status.value.lower()}", status) for status in ResultStatus]
    # One PASS and one FAIL of equal weight; every other status is left out.
    assert compute_score(rules, results) == 50


def test_no_score_without_verdicts_or_weight() -> None:
    rules = [make_rule("a.info", severity="info"), make_rule("b.high")]
    assert compute_score(rules, [_result("b.high", ResultStatus.ERROR)]) is None
    assert compute_score(rules, [_result("a.info", ResultStatus.PASS)]) is None
    assert compute_score(rules, []) is None
