"""Keep the developer's SSH agent and ~/.ssh keys out of the unit tests."""

from typing import Any

import pytest

from egida.execution import ssh


@pytest.fixture(autouse=True)
def no_local_ssh_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    async def no_agent() -> tuple[Any | None, list[Any]]:
        return None, []

    monkeypatch.setattr(ssh, "_agent_keys", no_agent)
    monkeypatch.setattr(ssh, "default_client_keys", lambda ssh_dir=None: [])
