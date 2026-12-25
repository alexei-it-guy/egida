"""The local run record: clear errors when it cannot be written, checked before changes."""

import os
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from egida.core import files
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
    assert "2 change(s) are applied on the server (x.1, x.3)" in message
    assert "/var/backups/egida/20261222T173638Z" in message
    assert "no further change was made" in message
    assert error.value.run is run  # the caller can still show every change


def test_a_record_that_fails_after_an_undo_says_what_the_undo_reverted(blocked: Path) -> None:
    # 1 was rolled back when it was applied; the undo acted on 2 (reverted) and 3 (failed).
    run = _run(ChangeStatus.ROLLED_BACK, ChangeStatus.ROLLED_BACK, ChangeStatus.UNDO_FAILED)

    with pytest.raises(RunRecordError) as error:
        RunRecorder(blocked).record_undo(run, {2, 3})

    message = str(error.value)
    assert "Nothing is changed on the server" not in message
    assert "The undo reverted 1 change(s) on the server (x.2)" in message
    assert "still list them as applied: do not run that rollback.sh" in message
    assert "1 change(s) are still applied on the server (x.3)" in message
    assert error.value.run is run


def test_an_undo_that_reverted_nothing_says_so(blocked: Path) -> None:
    with pytest.raises(RunRecordError) as error:
        RunRecorder(blocked).record_undo(_run(ChangeStatus.APPLIED), {1})

    message = str(error.value)
    assert "The undo reverted nothing on the server" in message
    assert "1 change(s) are still applied on the server (x.1)" in message


def test_the_record_folder_is_checked_without_leaving_anything(
    tmp_path: Path, blocked: Path
) -> None:
    folder = tmp_path / "runs" / "web01"

    check_record_dir(folder)

    assert folder.is_dir() and not list(folder.iterdir())
    with pytest.raises(RunRecordError, match="Nothing was changed on the server"):
        check_record_dir(blocked.parent)


def test_private_folders_are_0700_on_posix(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(Path, "mkdir", lambda _self, **kwargs: calls.append(kwargs))

    make_private_dir(tmp_path / "EGIDA", system="linux")

    assert calls == [{"parents": True, "exist_ok": True, "mode": 0o700}]


def test_on_windows_the_first_new_folder_gets_the_private_acl(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    created: list[Path] = []

    def create(folder: Path) -> None:
        folder.mkdir()
        created.append(folder)

    monkeypatch.setattr(files, "create_private_folder", create)
    existing = tmp_path / "existing"
    existing.mkdir()

    make_private_dir(existing / "EGIDA" / "runs" / "web01", system="win32")
    make_private_dir(existing / "EGIDA" / "runs" / "web02", system="win32")
    make_private_dir(existing, system="win32")

    # Only the top folder each call created; what is inside inherits it, and a folder
    # that already existed (even a user-chosen --runs-dir) keeps its own ACL.
    assert created == [existing / "EGIDA", existing / "EGIDA" / "runs" / "web02"]
    assert (existing / "EGIDA" / "runs" / "web01").is_dir()


def test_on_windows_a_folder_that_cannot_be_made_private_is_not_created(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def refuse(_folder: Path) -> None:
        raise OSError("could not read the current user's SID from whoami")

    monkeypatch.setattr(files, "create_private_folder", refuse)

    with pytest.raises(OSError, match="SID"):
        make_private_dir(tmp_path / "EGIDA" / "runs", system="win32")

    # Nothing a later call could find and take as private.
    assert not (tmp_path / "EGIDA").exists()


def test_the_windows_acl_is_protected_and_names_only_three_accounts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(files, "_user_sid", lambda: "S-1-5-21-1-2-3-1001")

    assert files.private_sddl() == (
        "D:P(A;OICI;FA;;;S-1-5-21-1-2-3-1001)(A;OICI;FA;;;S-1-5-18)(A;OICI;FA;;;S-1-5-32-544)"
    )


@pytest.mark.skipif(sys.platform != "win32", reason="Windows ACLs")
def test_on_windows_the_folder_acl_grants_only_the_user_system_and_administrators(
    tmp_path: Path,
) -> None:
    folder = tmp_path / "EGIDA"
    make_private_dir(folder / "runs", system="win32")

    for path in (folder, folder / "runs"):
        icacls = Path(os.environ["SystemRoot"]) / "System32" / "icacls.exe"
        listing = subprocess.run(
            [str(icacls), str(path)], capture_output=True, check=True
        ).stdout.decode("utf-8", errors="replace")
        entries = [line for line in listing.splitlines() if ":(" in line]
        assert len(entries) == 3, listing  # the user, SYSTEM, Administrators: nobody else
        inherited = all("(I)" in line for line in entries)
        assert inherited == (path != folder), listing  # nothing from above the top folder
    (folder / "runs" / "manifest.json").write_text("{}", encoding="utf-8")
