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


class KeyPassphraseError(TargetConnectionError):
    """The private key is encrypted and its passphrase is missing (``needed``) or wrong.

    Raised before anything is sent to the server, so asking for the passphrase and trying
    again is safe.
    """

    def __init__(self, path: str, *, needed: bool) -> None:
        self.path = path
        self.needed = needed
        super().__init__(
            f"the key {path} is encrypted: its passphrase is needed"
            if needed
            else f"the passphrase for the key {path} is incorrect"
        )


class RunRecordError(EgidaError):
    """The local record of an apply run (manifest, CHANGES.md, backups) could not be written.

    ``run`` is the run as it stood when the write failed (None when nothing had started),
    so the caller can still show every change and its status.
    """

    def __init__(self, message: str, run: "ApplyRun | None" = None) -> None:
        super().__init__(message)
        self.run = run
