from pathlib import Path

from typer.testing import CliRunner

from egida.cli.app import app


def test_sudoers_output_never_contains_crlf(tmp_path: Path) -> None:
    destination = tmp_path / "egida-audit.sudoers"
    result = CliRunner().invoke(app, ["privileges", "sudoers", "--user", "auditor",
                                      "--output", str(destination)])
    assert result.exit_code == 0
    data = destination.read_bytes()
    assert b"\r" not in data
    assert b"auditor ALL=(root) NOPASSWD: EGIDA_AUDIT\n" in data


def test_sudoers_stdout_never_contains_crlf() -> None:
    result = CliRunner().invoke(app, ["privileges", "sudoers", "--user", "auditor"])
    assert result.exit_code == 0
    assert b"\r" not in result.stdout_bytes
    assert b"Cmnd_Alias EGIDA_AUDIT" in result.stdout_bytes
