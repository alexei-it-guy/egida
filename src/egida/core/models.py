from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator


class TargetKind(StrEnum):
    LOCAL = "local"
    SSH = "ssh"


class PrivilegeLevel(StrEnum):
    NONE = "NONE"
    USER = "USER"
    SUDO = "SUDO"
    ROOT = "ROOT"


class PrivilegeMode(StrEnum):
    STANDARD_USER = "standard-user"
    SUDO_ON_DEMAND = "sudo-on-demand"
    RESTRICTED_ADMINISTRATOR = "restricted-administrator"


class AuditPhase(StrEnum):
    DISCOVERY = "DISCOVERY"
    UNPRIVILEGED = "UNPRIVILEGED"
    PRIVILEGE_ASSESSMENT = "PRIVILEGE_ASSESSMENT"
    PRIVILEGED = "PRIVILEGED"
    FINAL = "FINAL"


class AuditTarget(BaseModel):
    kind: TargetKind
    host: str = "localhost"
    user: str | None = None
    port: int = Field(default=22, ge=1, le=65535)
    known_hosts: str | None = None
    key_filename: str | None = None
    timeout: float = Field(default=10.0, gt=0, le=300)
    proxy_jump: str | None = None


class InventoryTarget(BaseModel):
    user: str
    host: str
    port: int = Field(default=22, ge=1, le=65535)
    proxy_jump: str | None = None


class TargetFacts(BaseModel):
    """Read-only facts discovered on the audited host before any rule runs."""

    uid: int | None = None
    user: str | None = None
    distribution_id: str | None = None
    distribution_version: str | None = None
    distribution_like: list[str] = Field(default_factory=list)
    distribution_name: str | None = None
    kernel: str | None = None
    architecture: str | None = None
    hostname: str | None = None
    init_system: str = "unknown"
    package_manager: str | None = None
    virtualization: str | None = None
    tools_probed: bool = False
    available_tools: list[str] = Field(default_factory=list)
    tool_paths: dict[str, str] = Field(default_factory=dict)
    host_key_fingerprint: str | None = None
    discovery_errors: list[str] = Field(default_factory=list)

    @property
    def distribution(self) -> str | None:
        if not self.distribution_id:
            return None
        return " ".join(item for item in (self.distribution_id, self.distribution_version) if item)

    def has_tool(self, name: str) -> bool:
        """Unknown when tools were not probed, so assume present and let execution decide."""
        return not self.tools_probed or name in self.available_tools

    def matches_distribution(self, supported: list[str]) -> bool | None:
        """True/False when known, None when the distribution could not be identified."""
        if not supported:
            return True
        if not self.distribution_id:
            return None
        names = {self.distribution_id, *self.distribution_like}
        return bool(names & {item.lower() for item in supported})


class AuditRule(BaseModel):
    id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]+$")
    title: str
    description: str = ""
    category: str
    severity: str
    supported_distributions: list[str] = Field(default_factory=list)
    check_type: str
    parameters: dict[str, Any] = Field(default_factory=dict)
    expected_values: list[Any] = Field(default_factory=list)
    operator: Literal[
        "contains",
        "equals",
        "not_contains",
        "not_equals",
        "in",
        "not_in",
        "regex",
        "numeric_gt",
        "numeric_gte",
        "numeric_lt",
        "numeric_lte",
    ] = "contains"
    remediation_recommendation: str = ""
    references: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    required_privilege: PrivilegeLevel = PrivilegeLevel.NONE
    platforms: list[str] = Field(default_factory=list)
    distribution: str | None = None

    @field_validator("check_type")
    @classmethod
    def reject_arbitrary_commands(cls, value: str) -> str:
        if value in {"shell", "command", "arbitrary_command"}:
            raise ValueError("arbitrary command checks are forbidden")
        return value


class ResultStatus(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARNING = "WARNING"
    ERROR = "ERROR"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    NOT_CHECKED = "NOT_CHECKED"


class AuditResult(BaseModel):
    rule_id: str
    status: ResultStatus
    evidence: str = ""
    error: str | None = None
    privilege_level: PrivilegeLevel = PrivilegeLevel.NONE
    execution_method: str = "trusted-handler"
    source: str = "unknown"
    limitation: str | None = None
    evaluated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class Finding(BaseModel):
    rule_id: str
    title: str
    severity: str
    status: ResultStatus
    description: str
    evidence: str
    recommendation: str
    references: list[str] = Field(default_factory=list)
    target: AuditTarget
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


class AuditReport(BaseModel):
    audit_id: str = Field(default_factory=lambda: str(uuid4()))
    started_at: datetime
    finished_at: datetime
    target: AuditTarget
    distribution: str | None = None
    kernel: str | None = None
    target_facts: TargetFacts | None = None
    executed_rules: list[str] = Field(default_factory=list)
    results: list[AuditResult] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    execution_errors: list[str] = Field(default_factory=list)
    audit_coverage: float = Field(default=0.0, ge=0, le=1)
    phase: AuditPhase = AuditPhase.FINAL
    privilege_mode: PrivilegeMode = PrivilegeMode.STANDARD_USER
    authorization_status: str = "not-requested"
    authorization_method: str = "none"
    authorization_detail: str | None = None
    pending_rules: list[str] = Field(default_factory=list)
