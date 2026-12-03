class EgidaError(Exception):
    pass


class RuleValidationError(EgidaError):
    pass


class HostKeyValidationError(EgidaError):
    pass


class TargetConnectionError(EgidaError):
    """The audit target could not be reached or authenticated."""
