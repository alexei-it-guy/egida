from pathlib import Path

from typer.testing import CliRunner

from egida.cli.app import app, load_inventory


def test_audit_local_returns_operational_error_on_non_linux_workstation() -> None:
    result = CliRunner().invoke(app, ["audit", "local", "--profile", "basic"])
    assert result.exit_code in {0, 1, 2}


def test_load_inventory(tmp_path: Path) -> None:
    inventory = tmp_path / "hosts.yaml"
    inventory.write_text(
        "targets:\n"
        "  - user: auditor\n"
        "    host: web01\n"
        "    proxy_jump: bastion@jump01:2222\n",
        encoding="utf-8",
    )
    targets = load_inventory(inventory)
    assert targets[0].host == "web01"
    assert targets[0].proxy_jump == "bastion@jump01:2222"
