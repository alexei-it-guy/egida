from importlib import import_module
from typing import Any

from typer.testing import CliRunner

from egida.cli.app import app


def test_ssh_password_is_read_from_stdin_and_not_echoed(monkeypatch: Any) -> None:
    cli_module = import_module("egida.cli.app")
    received: dict[str, Any] = {}

    def capture_audit(*_args: Any, **kwargs: Any) -> None:
        received.update(kwargs)

    monkeypatch.setattr(cli_module, "_run_audit", capture_audit)
    result = CliRunner().invoke(
        app,
        ["audit", "ssh", "root@192.168.70.2", "--password-stdin"],
        input="ssh-secret\n",
    )

    assert result.exit_code == 0
    assert received["ssh_password"] == "ssh-secret"
    assert "ssh-secret" not in result.output
