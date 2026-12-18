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

from egida.evidence.sanitizer import sanitize
from egida.execution.base import SAFE_PATH
from egida.remediation.models import ApplyRun, ChangeStatus

_UNSAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


def run_directory(root: Path, host: str, run_id: str) -> Path:
    return root / (_UNSAFE_NAME.sub("_", host) or "host") / run_id


def _private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        path.chmod(0o700)
    except OSError:
        pass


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
