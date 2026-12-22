class EgidaError(Exception):
    pass


class RuleValidationError(EgidaError):
    pass


class HostKeyValidationError(EgidaError):
    pass


class TargetConnectionError(EgidaError):
    """The audit target could not be reached or authenticated."""


class RunRecordError(EgidaError):
    """The local record of an apply run (manifest, CHANGES.md, backups) could not be written."""
