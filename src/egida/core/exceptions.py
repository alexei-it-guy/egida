from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from egida.remediation.models import ApplyRun


class EgidaError(Exception):
    pass


class RuleValidationError(EgidaError):
    pass


class HostKeyValidationError(EgidaError):
    pass


class TargetConnectionError(EgidaError):
    """The audit target could not be reached or authenticated."""


class RunRecordError(EgidaError):
    """The local record of an apply run (manifest, CHANGES.md, backups) could not be written.

    ``run`` is the run as it stood when the write failed (None when nothing had started),
    so the caller can still show every change and its status.
    """

    def __init__(self, message: str, run: "ApplyRun | None" = None) -> None:
        super().__init__(message)
        self.run = run
