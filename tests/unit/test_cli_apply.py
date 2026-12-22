"""`egida apply`: plan, confirmation, apply and undo through the CLI."""

from pathlib import Path

import pytest
from typer.testing import CliRunner

from egida.cli import app as cli_module
from egida.cli.app import app
from egida.execution.base import Executor
from tests.fake_linux import FakeLinux, File

RULES = "filesystem.crontab-permissions,users.password-max-days"


@pytest.fixture
def host(monkeypatch: pytest.MonkeyPatch) -> FakeLinux:
    fake = FakeLinux(
        {
            "/etc/crontab": File("SHELL=/bin/sh\n", "644"),
            "/etc/login.defs": File("PASS_MAX_DAYS 99999\n", "644"),
        }
    )

    async def fake_open(*_args: object, **_kwargs: object) -> Executor:
        return fake

    monkeypatch.setattr(cli_module, "_open", fake_open)
    return fake


def _apply(tmp_path: Path, *extra: str, stdin: str | None = None) -> object:
    return CliRunner().invoke(
        app,
        ["apply", "ssh", "root@web01", "--rules", RULES, "--runs-dir", str(tmp_path), *extra],
        input=stdin,
    )


def test_dry_run_shows_the_plan_and_changes_nothing(host: FakeLinux, tmp_path: Path) -> None:
    result = _apply(tmp_path, "--dry-run")
    assert result.exit_code == 0, result.output  # type: ignore[attr-defined]
    assert "/etc/crontab: 644 -> 0600" in result.output  # type: ignore[attr-defined]
    assert host.files["/etc/crontab"].mode == "644"
    assert not list(tmp_path.iterdir())


def test_declining_the_prompt_applies_nothing(host: FakeLinux, tmp_path: Path) -> None:
    result = _apply(tmp_path, stdin="n\n")
    assert result.exit_code == 0
    assert "Apply 2 change(s) to web01?" in result.output  # type: ignore[attr-defined]
    assert host.files["/etc/crontab"].mode == "644"


def test_non_interactive_needs_yes(host: FakeLinux, tmp_path: Path) -> None:
    result = _apply(tmp_path, "--non-interactive")
    assert "needs --yes" in result.output  # type: ignore[attr-defined]
    assert host.files["/etc/crontab"].mode == "644"


def test_apply_then_undo(host: FakeLinux, tmp_path: Path) -> None:
    result = _apply(tmp_path, "--yes")
    assert result.exit_code == 0, result.output  # type: ignore[attr-defined]
    assert host.files["/etc/crontab"].mode == "600"
    (manifest,) = tmp_path.glob("web01/*/manifest.json")
    assert (manifest.parent / "rollback.sh").exists()
    undone = CliRunner().invoke(app, ["apply", "undo", "root@web01", str(manifest), "--yes"])
    assert undone.exit_code == 0, undone.output
    assert "Every applied change was undone." in undone.output
    assert host.files["/etc/crontab"].mode == "644"
    assert host.files["/etc/login.defs"].content == "PASS_MAX_DAYS 99999\n"


def test_rule_selection_is_explicit(host: FakeLinux, tmp_path: Path) -> None:
    neither = CliRunner().invoke(app, ["apply", "ssh", "root@web01", "--dry-run"])
    assert neither.exit_code != 0
    unknown = CliRunner().invoke(
        app, ["apply", "ssh", "root@web01", "--rules", "nope.rule", "--dry-run"]
    )
    assert unknown.exit_code != 0


def test_ssh_fix_runs_the_anti_lockout_flow(
    host: FakeLinux, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    host.files["/etc/ssh/sshd_config"] = File("MaxAuthTries 6\n", "644")
    host.uid, host.sudo = 1000, "nopasswd"
    attempts: list[str] = []

    async def fake_connect(target: object, **_kwargs: object) -> Executor:
        attempts.append("new connection")
        return host

    monkeypatch.setattr(cli_module, "connect", fake_connect)
    result = CliRunner().invoke(
        app,
        [
            "apply",
            "ssh",
            "admin@web01",
            "--rules",
            "ssh.max-auth-tries",
            "--runs-dir",
            str(tmp_path),
            "--rollback-seconds",
            "60",
            "--yes",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "rolled back after 60s unless a new SSH connection succeeds" in result.output
    assert attempts == ["new connection"]
    assert host.sshd_t()["maxauthtries"] == "4"
    assert host.reloads == 1


def test_an_unwritable_record_folder_stops_apply_before_connecting(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    async def no_connection(*_args: object, **_kwargs: object) -> Executor:
        raise AssertionError("apply must not connect when it cannot record the run")

    monkeypatch.setattr(cli_module, "_open", no_connection)
    taken = tmp_path / "runs-is-a-file"
    taken.write_text("", encoding="utf-8")

    result = _apply(taken, "--yes")

    assert result.exit_code == 2  # type: ignore[attr-defined]
    assert "cannot write the local run record" in result.output  # type: ignore[attr-defined]
    assert "Nothing was changed on the server" in result.output  # type: ignore[attr-defined]
