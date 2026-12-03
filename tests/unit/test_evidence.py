from egida.core.models import PrivilegeLevel
from egida.evidence.collector import collect


def test_evidence_redacts_secrets() -> None:
    record = collect("rule", "target", "password=secret-value", PrivilegeLevel.USER)
    assert "secret-value" not in record.output
    assert "REDACTED" in record.output
