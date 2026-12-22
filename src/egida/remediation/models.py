"""Plan and outcome of an apply run."""

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, Field


class ChangeStatus(StrEnum):
    #: Planned and allowed; apply mode may run it.
    READY = "ready"
    #: Already compliant on the live host: nothing to do.
    NOOP = "noop"
    #: Refused by a safety rule (anti-lockout, would loosen a mode, missing file...).
    BLOCKED = "blocked"
    #: No handler for this fix type yet.
    UNSUPPORTED = "unsupported"
    #: Applied and verified: the rule now passes.
    APPLIED = "applied"
    #: Applied, verification failed, and the change was undone.
    ROLLED_BACK = "rolled-back"
    #: A step failed; the change was undone (see ``error``).
    FAILED = "failed"
    #: Undo also failed: the host needs attention (see ``error`` and rollback.sh).
    UNDO_FAILED = "undo-failed"


class Step(BaseModel):
    """One write operation; ``stdin`` carries file content and is never stored."""

    command: str
    stdin: str | None = Field(default=None, exclude=True)
    #: False for steps that only prepare (backup directory, backup copy).
    mutates: bool = True


class Backup(BaseModel):
    path: str
    server_copy: str
    #: Name of the local copy in the run directory, when the content was read.
    local_copy: str | None = None


class PlannedChange(BaseModel):
    index: int
    rule_id: str
    title: str
    fix_type: str
    target: str
    params: dict[str, object] = Field(default_factory=dict)
    status: ChangeStatus
    reason: str | None = None
    #: Unified diff for files, ``old -> new`` for modes and kernel parameters.
    diff: str = ""
    affects_ssh: bool = False
    warnings: list[str] = Field(default_factory=list)


class AppliedChange(PlannedChange):
    undo: list[Step] = Field(default_factory=list)
    backups: list[Backup] = Field(default_factory=list)
    error: str | None = None
    verification: str | None = None


class ApplyRun(BaseModel):
    """Everything a later undo needs, written as manifest.json."""

    run_id: str
    host: str
    host_key_fingerprint: str | None = None
    started_at: datetime
    finished_at: datetime | None = None
    backup_dir: str
    dry_run: bool = False
    changes: list[AppliedChange] = Field(default_factory=list)

    @property
    def applied(self) -> list[AppliedChange]:
        return [change for change in self.changes if change.status == ChangeStatus.APPLIED]
