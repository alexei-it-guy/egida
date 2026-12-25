"""Local folders that hold EGIDA's private data: host keys, recent servers, run records."""

import functools
import os
import re
import subprocess
import sys
from pathlib import Path

# SYSTEM and the local Administrators group, by SID so the names' language does not matter.
_WINDOWS_ADMIN_SIDS = ("S-1-5-18", "S-1-5-32-544")
_ERROR_ALREADY_EXISTS = 183


def make_private_dir(path: Path, *, system: str = sys.platform) -> None:
    """Create ``path`` and its parents, readable only by the current user.

    POSIX: mode 0700. Windows: the first folder this call creates is created with a
    protected ACL that grants exactly the current user, SYSTEM and Administrators, and
    everything inside inherits it, so the folder is private wherever it is, even under a
    drive root that lets every user write. Mode 0o700 is not used there: from Python 3.13
    it becomes an ACL that grants each item's *owner* rather than the user, and an item
    created inside it by a program run as administrator is then owned by Administrators
    and locks the user out. Folders that already exist keep their ACL. Raises OSError.
    """
    if system != "win32":
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        return
    first = _first_missing(path)
    if first is not None:
        try:
            create_private_folder(first)
        except FileExistsError:
            pass  # created meanwhile by someone else: it keeps its own ACL
    path.mkdir(parents=True, exist_ok=True)


def _first_missing(path: Path) -> Path | None:
    for folder in [*reversed(path.parents), path]:
        if not folder.exists():
            return folder
    return None


def private_sddl() -> str:
    """The folder's security descriptor: protected (P), so nothing is inherited from the
    parent, with full control for the user, SYSTEM and Administrators, inherited (OICI)."""
    grants = "".join(f"(A;OICI;FA;;;{sid})" for sid in (_user_sid(), *_WINDOWS_ADMIN_SIDS))
    return f"D:P{grants}"


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    class _SecurityAttributes(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", wintypes.LPVOID),
            ("bInheritHandle", wintypes.BOOL),
        ]

    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _to_descriptor = _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW
    _to_descriptor.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.LPVOID),
        ctypes.POINTER(wintypes.ULONG),
    ]
    _to_descriptor.restype = wintypes.BOOL
    _create_directory = _kernel32.CreateDirectoryW
    _create_directory.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(_SecurityAttributes)]
    _create_directory.restype = wintypes.BOOL
    _local_free = _kernel32.LocalFree
    _local_free.argtypes = [wintypes.LPVOID]
    _local_free.restype = wintypes.LPVOID

    def create_private_folder(folder: Path) -> None:
        """Create ``folder`` (its parent must exist) with the private ACL, in one step."""
        descriptor = wintypes.LPVOID()
        if not _to_descriptor(private_sddl(), 1, ctypes.byref(descriptor), None):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            attributes = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), descriptor, False)
            if not _create_directory(str(folder), ctypes.byref(attributes)):
                code = ctypes.get_last_error()
                if code == _ERROR_ALREADY_EXISTS:
                    raise FileExistsError(17, "the folder already exists", str(folder))
                raise ctypes.WinError(code)
        finally:
            _local_free(descriptor)

else:

    def create_private_folder(folder: Path) -> None:
        raise OSError("folders with a Windows ACL can only be created on Windows")


@functools.cache
def _user_sid() -> str:
    """The current user's SID, from System32's whoami (by full path, never from PATH)."""
    system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    try:
        result = subprocess.run(
            [str(system32 / "whoami.exe"), "/user", "/fo", "csv", "/nh"],
            capture_output=True,
            check=True,
            timeout=30,
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        raise OSError("could not read the current user's SID from whoami") from exc
    match = re.search(r"S-1-[0-9-]+", result.stdout.decode("utf-8", errors="replace"))
    if match is None:
        raise OSError("could not read the current user's SID from whoami")
    return match.group(0)
