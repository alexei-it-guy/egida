"""Local folders that hold EGIDA's private data: host keys, recent servers, run records."""

import functools
import os
import re
import subprocess
import sys
from pathlib import Path

# SYSTEM and the local Administrators group, by SID so the names' language does not matter.
_WINDOWS_ADMIN_SIDS = ("S-1-5-18", "S-1-5-32-544")


def make_private_dir(path: Path, *, system: str = sys.platform) -> None:
    """Create ``path`` and its parents, readable only by the current user.

    POSIX: mode 0700. Windows: the first folder this call creates gets an explicit ACL
    (the current user, SYSTEM and Administrators, inherited by everything inside it), so
    the folder is private wherever it is, even under a drive root that lets every user
    write. Mode 0o700 is not used there: from Python 3.13 it becomes an ACL that grants
    each item's *owner* rather than the user, and an item created inside it by a program
    run as administrator is then owned by Administrators and locks the user out.
    Folders that already exist keep their ACL. Raises OSError.
    """
    if system != "win32":
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        return
    first = _first_missing(path)
    if first is not None:
        try:
            first.mkdir()
        except FileExistsError:
            pass  # created meanwhile by someone else: it keeps its own ACL
        else:
            try:
                restrict_to_user(first)
            except OSError:
                # Never leave behind a folder that a later call would take as private.
                first.rmdir()
                raise
    path.mkdir(parents=True, exist_ok=True)


def _first_missing(path: Path) -> Path | None:
    for folder in [*reversed(path.parents), path]:
        if not folder.exists():
            return folder
    return None


def restrict_to_user(folder: Path) -> None:
    """Windows: replace ``folder``'s ACL with the current user, SYSTEM and Administrators."""
    grants = [f"*{sid}:(OI)(CI)F" for sid in (_user_sid(), *_WINDOWS_ADMIN_SIDS)]
    _system32_run("icacls.exe", str(folder), "/inheritance:r", "/grant:r", *grants)


@functools.cache
def _user_sid() -> str:
    output = _system32_run("whoami.exe", "/user", "/fo", "csv", "/nh")
    match = re.search(r"S-1-[0-9-]+", output)
    if match is None:
        raise OSError("could not read the current user's SID from whoami")
    return match.group(0)


def _system32_run(program: str, *args: str) -> str:
    """Run a Windows tool from System32 by full path, never one found on PATH."""
    system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    try:
        result = subprocess.run(
            [str(system32 / program), *args], capture_output=True, check=True, timeout=30
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        raise OSError(f"{program} could not make the folder private") from exc
    return result.stdout.decode("utf-8", errors="replace")
