import pytest

from egida.core.exceptions import HostKeyValidationError
from egida.execution.ssh import SSHExecutor


def test_ssh_requires_existing_known_hosts(tmp_path) -> None:
    with pytest.raises(HostKeyValidationError):
        SSHExecutor("localhost", "user", known_hosts=str(tmp_path / "missing"))
