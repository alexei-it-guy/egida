from egida.core.models import AuditTarget, TargetKind


def test_target_validates_defaults() -> None:
    target = AuditTarget(kind=TargetKind.LOCAL)
    assert target.host == "localhost"
