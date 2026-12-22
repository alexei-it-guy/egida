from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal
from uuid import uuid4

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator, model_validator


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


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def weight(self) -> int:
        """Points in the 0-100 score; info rules do not count."""
        return {"critical": 10, "high": 6, "medium": 3, "low": 1, "info": 0}[self.value]


class Expect(BaseModel):
    """What the parsed output must satisfy for the rule to pass."""

    model_config = ConfigDict(extra="forbid")

    operator: str = "equals"
    value: Any = None
    #: Look up one entry of a ``key_value`` result (case-insensitive).
    key: str | None = None
    #: Keep only ``table`` rows whose columns equal these values.
    where: dict[str, Any] | None = None
    #: Project one column of the remaining ``table`` rows.
    field: str | None = None
    #: Outcome when ``key`` is absent from the output.
    missing: Literal["fail", "pass"] = "fail"


class Check(BaseModel):
    """One whitelisted command, how to parse its output and what to expect."""

    model_config = ConfigDict(extra="forbid")

    command: str
    parse: str = "raw"
    args: dict[str, Any] = Field(default_factory=dict)
    expect: Expect | None = None
    #: Distribution IDs (or ID_LIKE values) this variant applies to; empty = any.
    when: list[str] = Field(default_factory=list)
    #: Evidence only: the result is MANUAL (human review), never PASS or FAIL.
    collect: bool = False
    #: Exit codes whose output is meaningful (e.g. 3 for ``systemctl is-active`` on an
    #: inactive unit). Others mean the command failed; ``exit_code`` parsing accepts all.
    ok_exit_codes: list[int] = Field(default_factory=lambda: [0])
    #: Exit codes meaning the control does not apply on this host.
    not_applicable_exit_codes: list[int] = Field(default_factory=list)
    #: What a missing program means: try the fallback, the control does not apply (no
    #: sshd binary means there is no SSH server to audit), or a human must check it
    #: (no firewall tool at all: filtering may happen upstream).
    if_missing: Literal["fallback", "not_applicable", "manual"] = "fallback"
    #: Exit codes of a command that ran but could not see everything (``find`` meeting
    #: an unreadable directory): the result is MANUAL with what was found, never PASS.
    partial_exit_codes: list[int] = Field(default_factory=list)
    #: Init system this command needs; on a host known to use another one the result is
    #: NOT_APPLICABLE instead of a misleading error.
    init: Literal["systemd", "openrc"] | None = None
    #: Tried when this command is missing or exits with a code not in ok_exit_codes.
    fallback: "Check | None" = None
    #: Shown with the result when this command produced it.
    note: str | None = None
    #: Seconds the command may run; slow scans (``find`` over a filesystem) raise it.
    timeout: float = Field(default=10.0, gt=0, le=300)

    @model_validator(mode="after")
    def needs_expectation(self) -> "Check":
        if not self.collect and self.expect is None:
            raise ValueError("a check needs expect unless collect is true")
        return self

    def chain(self) -> list["Check"]:
        checks: list[Check] = [self]
        while checks[-1].fallback is not None:
            fallback = checks[-1].fallback
            assert fallback is not None
            checks.append(fallback)
        return checks


class AuditRule(BaseModel):
    """A catalogue rule (schema v2): metadata plus one or more check variants."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]+$")
    title: str
    description: str = ""
    category: str
    severity: Severity
    distributions: list[str] = Field(default_factory=list)
    required_privilege: PrivilegeLevel = Field(
        default=PrivilegeLevel.NONE,
        validation_alias=AliasChoices("privilege", "required_privilege"),
    )
    #: A missing tool or service means NOT_APPLICABLE instead of ERROR.
    optional: bool = False
    check: list[Check]
    remediation: str = ""
    references: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    profiles: list[str] = Field(default_factory=list)
    # Reserved for the remediation engine; validated now so the catalogue stays stable.
    fix: dict[str, Any] | None = None
    flags: dict[str, bool] = Field(default_factory=dict)
    preconditions: list[str] = Field(default_factory=list)
    conflicts_with_roles: list[str] = Field(default_factory=list)

    @field_validator("required_privilege", mode="before")
    @classmethod
    def upper_privilege(cls, value: object) -> object:
        return value.upper() if isinstance(value, str) else value

    @field_validator("check", mode="before")
    @classmethod
    def single_check(cls, value: object) -> object:
        return [value] if isinstance(value, dict) else value

    @field_validator("check")
    @classmethod
    def at_least_one(cls, value: list[Check]) -> list[Check]:
        if not value:
            raise ValueError("a rule needs at least one check")
        return value

    def variant_for(self, facts: "TargetFacts | None") -> Check | None:
        """The first check variant whose ``when`` matches the target."""
        for check in self.check:
            if not check.when:
                return check
            if facts is not None and facts.matches_distribution(check.when):
                return check
        return None


class ResultStatus(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARNING = "WARNING"
    ERROR = "ERROR"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    NOT_CHECKED = "NOT_CHECKED"
    #: Evidence was collected for a human to review; no automatic verdict.
    MANUAL = "MANUAL"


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
