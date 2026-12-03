from contextlib import AbstractContextManager
from typing import Literal

from egida.core.models import PrivilegeMode
from egida.privileges.manager import PrivilegeManager


class PrivilegeSession(AbstractContextManager[PrivilegeManager]):
    def __init__(self, mode: PrivilegeMode) -> None:
        self.manager = PrivilegeManager(mode)

    def __enter__(self) -> PrivilegeManager:
        return self.manager

    def __exit__(self, exc_type: object, exc: object, tb: object) -> Literal[False]:
        self.manager.close()
        return False
