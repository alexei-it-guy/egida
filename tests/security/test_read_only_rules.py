import pytest
from pydantic import ValidationError

from egida.core.models import AuditRule


def test_arbitrary_shell_check_type_is_rejected() -> None:
    with pytest.raises(ValidationError):
        AuditRule(
            id="unsafe.rule",
            title="x",
            description="x",
            category="x",
            severity="high",
            check_type="shell",
            remediation_recommendation="none",
        )
