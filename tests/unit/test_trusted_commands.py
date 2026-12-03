from egida.execution.command import TRUSTED_COMMANDS


def test_trusted_command_registry_contains_only_fixed_executables() -> None:
    assert "passwd_database" in TRUSTED_COMMANDS
    assert all(";" not in command and "|" not in command for command in TRUSTED_COMMANDS.values())
