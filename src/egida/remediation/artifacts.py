"""Local record of an apply run: manifest.json, CHANGES.md, rollback.sh and backups.

The run directory is rewritten after every change, so an interrupted run still leaves a
manifest that ``egida apply undo`` and rollback.sh can use. Files are private to the user
(0600, directory 0700 where the platform supports it). Backups hold the original content
of managed configuration files (never secrets: secret files are only chmod'ed).
"""

import json
import os
import re
import shlex
from pathlib import Path

from egida.core.exceptions import RunRecordError
from egida.core.files import make_private_dir
from egida.evidence.sanitizer import sanitize
from egida.execution.base import SAFE_PATH
from egida.remediation.models import ApplyRun, ChangeStatus

_UNSAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


def run_directory(root: Path, host: str, run_id: str) -> Path:
    return root / (_UNSAFE_NAME.sub("_", host) or "host") / run_id


# Changes in these states are on the server; the others left it as it was.
_ON_SERVER = frozenset({ChangeStatus.APPLIED, ChangeStatus.UNDO_FAILED})


def _blocked_folder(path: Path) -> Path | None:
    """The first folder on the way to ``path`` that this user cannot open, if any."""
    for folder in [*reversed(path.parents), path]:
        try:
            os.listdir(folder)
        except PermissionError:
            return folder
        except OSError:
            return None  # missing from here on, or not a folder: nothing is blocked
    return None


def _access_hint(path: Path) -> str:
    blocked = _blocked_folder(path)
    if blocked is None:
        return "Check that this user can create and write files there."
    return (
        f"This user cannot open {blocked}. On Windows, a folder created by a program run "
        "as administrator belongs to Administrators: from an administrator PowerShell run "
        f'`icacls "{blocked}" /setowner <your user> /T /C`, then '
        f'`icacls "{blocked}" /reset /T /C`.'
    )


def _private_dir(path: Path) -> None:
    make_private_dir(path)
    try:
        path.chmod(0o700)
    except OSError:
        pass


def _reason(exc: OSError, path: Path) -> str:
    # Windows reports "already exists" when mkdir finds a folder it may not open.
    if isinstance(exc, FileExistsError | PermissionError) and _blocked_folder(path):
        return "access denied"
    return exc.strerror or type(exc).__name__


def check_record_dir(folder: Path) -> None:
    """Fail before anything changes when the run record could not be written in ``folder``.

    Raises RunRecordError.
    """
    probe = folder / ".egida-write-test"
    try:
        _private_dir(folder)
        probe.write_bytes(b"")
        probe.unlink()
    except OSError as exc:
        raise RunRecordError(
            f"cannot write the local run record in {folder} ({_reason(exc, folder)}). "
            f"Nothing was changed on the server. {_access_hint(folder)}"
        ) from exc


def _write(path: Path, content: str, mode: int = 0o600) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_bytes(content.encode("utf-8"))
    try:
        temporary.chmod(mode)
    except OSError:
        pass
    os.replace(temporary, path)


class RunRecorder:
    """Writes the run directory; pass ``recorder.record`` to ``apply_plan``."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory

    def record(self, run: ApplyRun, local_files: dict[str, str]) -> None:
        """Write the run directory; raises RunRecordError saying what the server holds."""
        try:
            self._write(run, local_files)
        except OSError as exc:
            on_server = [c for c in run.changes if c.status in _ON_SERVER]
            if on_server:
                state = (
                    f"{len(on_server)} change(s) are already applied on the server and not "
                    f"recorded here; their backups are in {run.backup_dir} on the server."
                )
            else:
                state = "Nothing is changed on the server."
            raise RunRecordError(
                f"could not write the local run record in {self.directory} "
                f"({_reason(exc, self.directory)}). {state} {_access_hint(self.directory)}"
            ) from exc

    def _write(self, run: ApplyRun, local_files: dict[str, str]) -> None:
        _private_dir(self.directory)
        if local_files:
            backups = self.directory / "backups"
            _private_dir(backups)
            for name, content in local_files.items():
                if _UNSAFE_NAME.search(name) or name.startswith("."):
                    raise ValueError(f"unsafe backup name: {name}")
                _write(backups / name, content)
        _write(self.directory / "manifest.json", run.model_dump_json(indent=2) + "\n")
        _write(self.directory / "CHANGES.md", changes_markdown(run))
        _write(self.directory / "rollback.sh", rollback_script(run), 0o700)


def load_manifest(path: Path) -> ApplyRun:
    data = json.loads(path.read_text(encoding="utf-8"))
    return ApplyRun.model_validate(data)


STATUS_LABEL = {
    ChangeStatus.READY: "planned",
    ChangeStatus.NOOP: "already compliant",
    ChangeStatus.BLOCKED: "blocked",
    ChangeStatus.UNSUPPORTED: "no automatic fix",
    ChangeStatus.APPLIED: "applied and verified",
    ChangeStatus.ROLLED_BACK: "rolled back",
    ChangeStatus.FAILED: "failed, nothing left changed",
    ChangeStatus.UNDO_FAILED: "UNDO FAILED: check the host",
}


def changes_markdown(run: ApplyRun) -> str:
    title = "EGIDA change plan" if run.dry_run else "EGIDA changes"
    lines = [
        f"# {title}: {run.host}",
        "",
        f"- Run: `{run.run_id}`",
        f"- Host key: `{run.host_key_fingerprint or 'local'}`",
        f"- Started: {run.started_at.isoformat()}",
    ]
    if run.finished_at:
        lines.append(f"- Finished: {run.finished_at.isoformat()}")
    lines += [f"- Server backups: `{run.backup_dir}`", ""]
    if run.applied:
        lines += [
            "Undo every applied change with `egida apply undo` or, on the server, "
            "`sudo sh rollback.sh`.",
            "",
        ]
    lines += ["| # | Rule | Fix | Result |", "|---|---|---|---|"]
    for change in run.changes:
        lines.append(
            f"| {change.index} | `{change.rule_id}` | {change.fix_type or '-'} "
            f"| {STATUS_LABEL[change.status]} |"
        )
    for change in run.changes:
        lines += ["", f"## {change.index}. {change.title}", "", f"Rule `{change.rule_id}`."]
        if change.target:
            lines.append(f"Target: `{change.target}`.")
        for text in (change.reason, change.error):
            if text:
                lines.append(f"\n> {sanitize(text)}")
        for warning in change.warnings:
            lines.append(f"\n> Warning: {warning}")
        if change.diff:
            lines += ["", "```diff", sanitize(change.diff).rstrip("\n"), "```"]
    return "\n".join(lines) + "\n"


def rollback_script(run: ApplyRun) -> str:
    lines = [
        "#!/bin/sh",
        f"# EGIDA rollback for {run.host}, run {run.run_id}.",
        "# Run as root on the server: sudo sh rollback.sh",
        "# Undoes the applied changes, newest first, from the backups in",
        f"# {run.backup_dir}.",
        "set -eu",
        f"PATH={shlex.quote(SAFE_PATH)}",
        "export PATH",
    ]
    applied = run.applied
    if not applied:
        lines.append("echo 'Nothing to undo.'")
    for change in reversed(applied):
        lines += ["", f"# {change.index}. {change.rule_id} ({change.fix_type})"]
        lines += [step.command for step in change.undo]
    lines.append("")
    return "\n".join(lines)
