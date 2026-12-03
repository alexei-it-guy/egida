from datetime import UTC, datetime

from pydantic import BaseModel

from egida.core.models import PrivilegeLevel
from egida.evidence.sanitizer import sanitize


class EvidenceRecord(BaseModel):
    rule_id: str
    target_id: str
    execution_method: str
    timestamp: datetime
    privilege_level: PrivilegeLevel
    source: str
    output: str
    limitation: str | None = None


def collect(
    rule_id: str,
    target_id: str,
    output: str,
    privilege: PrivilegeLevel,
    source: str = "executor",
    limitation: str | None = None,
) -> EvidenceRecord:
    return EvidenceRecord(
        rule_id=rule_id,
        target_id=target_id,
        execution_method="trusted-handler",
        timestamp=datetime.now(UTC),
        privilege_level=privilege,
        source=source,
        output=sanitize(output)[:4000],
        limitation=limitation,
    )
