"""Local folders that hold EGIDA's private data: host keys, recent servers, run records."""

import sys
from pathlib import Path


def make_private_dir(path: Path, *, system: str = sys.platform) -> None:
    """Create ``path`` and its parents, readable only by the current user.

    POSIX: mode 0700. Windows: no mode, so the folder inherits the ACL of the user's
    profile (%LOCALAPPDATA% grants the user, SYSTEM and Administrators). From Python 3.13
    mode 0o700 becomes an ACL that grants access to each item's *owner* rather than to
    the user; an item created inside it by a program run as administrator is then owned
    by Administrators and locks the user out.
    """
    if system == "win32":
        path.mkdir(parents=True, exist_ok=True)
    else:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
