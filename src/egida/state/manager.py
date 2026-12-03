from datetime import UTC, datetime

from pydantic import BaseModel, Field

from egida.core.models import AuditPhase, PrivilegeMode


class AuditState(BaseModel):
    audit_id: str
    target_id: str
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    finished_at: datetime | None = None
    phase: AuditPhase = AuditPhase.DISCOVERY
    executed_controls: list[str] = Field(default_factory=list)
    pending_controls: list[str] = Field(default_factory=list)
    completed_controls: list[str] = Field(default_factory=list)
    privilege_mode: PrivilegeMode = PrivilegeMode.STANDARD_USER
    authorization_status: str = "not-requested"
    execution_errors: list[str] = Field(default_factory=list)
    evidence_references: list[str] = Field(default_factory=list)


class AuditStateManager:
    def __init__(self, state: AuditState) -> None:
        self.state = state

    def advance(self, phase: AuditPhase) -> None:
        self.state.phase = phase

    def finish(self) -> None:
        self.state.phase = AuditPhase.FINAL
        self.state.finished_at = datetime.now(UTC)
