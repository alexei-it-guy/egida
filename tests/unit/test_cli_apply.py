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
