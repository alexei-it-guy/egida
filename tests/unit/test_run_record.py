"""The local run record: clear errors when it cannot be written, checked before changes."""

import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from egida.core.exceptions import RunRecordError
from egida.core.files import make_private_dir
from egida.remediation.artifacts import RunRecorder, check_record_dir
from egida.remediation.models import AppliedChange, ApplyRun, ChangeStatus


def _run(*statuses: ChangeStatus) -> ApplyRun:
    return ApplyRun(
        run_id="20261222T173638Z",
        host="web01",
        started_at=datetime(2026, 12, 22, tzinfo=UTC),
        backup_dir="/var/backups/egida/20261222T173638Z",
        changes=[
            AppliedChange(
                index=n,
                rule_id=f"x.{n}",
                title="x",
                fix_type="sysctl",
                target="x",
                status=status,
            )
            for n, status in enumerate(statuses, start=1)
        ],
    )


@pytest.fixture
def blocked(tmp_path: Path) -> Path:
    """A folder that cannot be created: its parent is a regular file."""
    parent = tmp_path / "not-a-folder"
    parent.write_text("", encoding="utf-8")
    return parent / "web01" / "20261222T173638Z"


def test_a_record_that_fails_before_any_change_says_the_server_is_untouched(
    blocked: Path,
) -> None:
    with pytest.raises(RunRecordError) as error:
        RunRecorder(blocked).record(_run(ChangeStatus.READY), {})

    message = str(error.value)
    assert str(blocked) in message and "Nothing is changed on the server" in message
    assert "Check that this user can create and write files there" in message


def test_a_folder_the_user_cannot_open_is_named_with_the_commands_to_fix_it(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    runs = tmp_path / "runs"
    real_listdir = os.listdir

    def listdir(path: Any) -> list[str]:
        if Path(path) == runs:
            raise PermissionError(13, "Access is denied")
        return real_listdir(path)

    def mkdir(self: Path, **_kwargs: Any) -> None:
        raise FileExistsError(17, "Cannot create a file when that file already exists")

    monkeypatch.setattr(os, "listdir", listdir)
    monkeypatch.setattr(Path, "mkdir", mkdir)

    with pytest.raises(RunRecordError) as error:
        check_record_dir(runs / "web01")

    message = str(error.value)
    assert "(access denied)" in message
    assert f"This user cannot open {runs}" in message
    assert f'icacls "{runs}" /setowner' in message and f'icacls "{runs}" /reset' in message


def test_a_record_that_fails_after_changes_says_where_their_backups_are(blocked: Path) -> None:
    run = _run(ChangeStatus.APPLIED, ChangeStatus.ROLLED_BACK, ChangeStatus.UNDO_FAILED)

    with pytest.raises(RunRecordError) as error:
        RunRecorder(blocked).record(run, {})

    message = str(error.value)
    assert "2 change(s) are already applied on the server" in message
    assert "/var/backups/egida/20261222T173638Z" in message


def test_the_record_folder_is_checked_without_leaving_anything(
    tmp_path: Path, blocked: Path
) -> None:
    folder = tmp_path / "runs" / "web01"

    check_record_dir(folder)

    assert folder.is_dir() and not list(folder.iterdir())
    with pytest.raises(RunRecordError, match="Nothing was changed on the server"):
        check_record_dir(blocked.parent)


@pytest.mark.parametrize(("system", "mode"), [("win32", None), ("linux", 0o700)])
def test_private_folders_skip_the_owner_only_acl_on_windows(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, system: str, mode: int | None
) -> None:
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(Path, "mkdir", lambda _self, **kwargs: calls.append(kwargs))

    make_private_dir(tmp_path / "EGIDA", system=system)

    assert calls[0].get("mode") == mode
    assert calls[0]["parents"] and calls[0]["exist_ok"]
