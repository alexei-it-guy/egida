from egida.core.models import PrivilegeMode
from egida.privileges.manager import AuthorizationStatus, PrivilegeManager
from tests.fakes import FakeHost, returns


async def test_standard_user_never_authorizes() -> None:
    manager = PrivilegeManager(PrivilegeMode.STANDARD_USER)
    assert await manager.authorize() == AuthorizationStatus.DENIED


async def test_sudo_unavailable_is_reported(monkeypatch) -> None:
    # An explicit non-root UID keeps the test independent of the user running pytest.
    manager = PrivilegeManager(PrivilegeMode.SUDO_ON_DEMAND, target_uid=1000)
    monkeypatch.setattr(manager, "sudo_available", returns(lambda: False))
    assert await manager.authorize() == AuthorizationStatus.UNAVAILABLE


async def test_authorization_cancellation_is_reported(monkeypatch) -> None:
    # An explicit non-root UID keeps the test independent of the user running pytest.
    manager = PrivilegeManager(PrivilegeMode.SUDO_ON_DEMAND, target_uid=1000)
    monkeypatch.setattr(manager, "sudo_available", returns(lambda: False))

    def cancel(_prompt: str) -> str:
        raise KeyboardInterrupt

    monkeypatch.setattr("egida.privileges.manager.getpass.getpass", cancel)
    assert await manager.authorize(prompt=True) == AuthorizationStatus.CANCELLED


def test_remote_uid_defines_effective_level() -> None:
    from egida.core.models import PrivilegeLevel

    assert PrivilegeManager(target_uid=0).effective_level == PrivilegeLevel.ROOT
    assert PrivilegeManager(target_uid=1000).effective_level == PrivilegeLevel.USER


def test_unknown_remote_uid_is_never_assumed_root() -> None:
    from egida.core.models import PrivilegeLevel

    manager = PrivilegeManager(PrivilegeMode.SUDO_ON_DEMAND, executor=FakeHost())
    assert manager.effective_level == PrivilegeLevel.USER


async def test_root_does_not_wrap_with_sudo() -> None:
    manager = PrivilegeManager(PrivilegeMode.SUDO_ON_DEMAND, target_uid=0)
    assert await manager.authorize() == AuthorizationStatus.AUTHORIZED
    assert manager.wrap("uname -r") == "uname -r"


def test_root_cannot_wrap_privileged_command_without_authorization() -> None:
    import pytest

    manager = PrivilegeManager(PrivilegeMode.SUDO_ON_DEMAND, target_uid=0)
    with pytest.raises(PermissionError, match="not authorized"):
        manager.wrap("uname -r")
