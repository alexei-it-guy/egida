"""Helpers shared by scripts/check.py and scripts/release.py. Standard library only.

Both scripts stand in for GitHub Actions on a developer machine: environments come from
uv, Linux runs in a WSL distribution, and everything they build or install goes under
``.local-ci/`` (git-ignored) here and ``~/.cache/egida-local-ci/`` inside WSL.
"""

import io
import re
import shutil
import subprocess
import sys
import tarfile
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCAL = ROOT / ".local-ci"
#: Relative to the WSL user's home; plain names, so they need no quoting in a script.
WSL_DIR = ".cache/egida-local-ci"
WSL_DISTRO = "Ubuntu-24.04"
#: The CI test matrix and the Python the CI builds releases with.
VERSIONS = ("3.12", "3.13")
BUILD_PYTHON = "3.12"
WINDOWS = sys.platform == "win32"


class StepFailed(Exception):
    """A step's command failed; its output has already been shown."""


def run(
    argv: Sequence[str | Path],
    *,
    cwd: Path | None = None,
    stdin: bytes | None = None,
    capture: bool = False,
    show: bool = True,
) -> bytes:
    """Run a command; raise StepFailed if it exits non-zero. Returns stdout if captured."""
    if show:
        print("$ " + " ".join(str(arg) for arg in argv), flush=True)
    result = subprocess.run(
        [str(arg) for arg in argv],
        cwd=cwd,
        input=stdin,
        stdout=subprocess.PIPE if capture else None,
        check=False,
    )
    if result.returncode != 0:
        raise StepFailed(f"{Path(str(argv[0])).name} exited with {result.returncode}")
    return result.stdout or b""


def package_version(init_py: str) -> str:
    match = re.search(r'^__version__ = "([^"]+)"', init_py, re.MULTILINE)
    if not match:
        raise StepFailed("no __version__ in src/egida/__init__.py")
    return match.group(1)


def working_tree_tar() -> bytes:
    """Tracked and untracked, not ignored, files as they are on disk now."""
    names = run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=ROOT,
        capture=True,
        show=False,
    )
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name in sorted(set(names.decode().split("\0")) - {""}):
            if (ROOT / name).is_file():
                tar.add(ROOT / name, arcname=name, recursive=False)
    return buffer.getvalue()


def committed_tar(ref: str) -> bytes:
    """The tree of ``ref`` exactly as committed, with .gitattributes applied."""
    return run(["git", "archive", "--format=tar", ref], cwd=ROOT, capture=True, show=False)


def extract(tar: bytes, dest: Path) -> None:
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    with tarfile.open(fileobj=io.BytesIO(tar)) as archive:
        archive.extractall(dest, filter="data")


def venv(path: Path, python: str) -> Path:
    """A uv environment for ``python`` at ``path``, kept between runs; its interpreter."""
    exe = path / ("Scripts/python.exe" if WINDOWS else "bin/python")
    if not exe.exists():
        run(["uv", "venv", "--quiet", "--python", python, path])
    return exe


def tool(python: Path, name: str) -> Path:
    """A console script installed in the environment of ``python``."""
    return python.parent / (f"{name}.exe" if WINDOWS else name)


@dataclass
class Wsl:
    distro: str = WSL_DISTRO

    def put(self, tar: bytes, folder: str) -> None:
        """Replace ``~/<WSL_DIR>/<folder>`` with the files of ``tar``."""
        target = f"$HOME/{WSL_DIR}/{folder}"
        script = f'rm -rf "{target}" && mkdir -p "{target}" && tar -x -C "{target}"'
        run(["wsl.exe", "-d", self.distro, "--", "sh", "-c", script], stdin=tar, show=False)

    def bash(self, script: str, *, capture: bool = False) -> bytes:
        """Run a bash script (``set -eu``, uv on PATH) given on stdin."""
        prelude = (
            "set -eu\n"
            'export PATH="$HOME/.local/bin:$PATH"\n'
            # Ubuntu's own python3 has no shared libpython, which PyInstaller needs.
            "export UV_PYTHON_PREFERENCE=only-managed\n"
            "command -v uv >/dev/null || { echo 'uv is not installed in this WSL "
            "distribution; install it with: curl -LsSf https://astral.sh/uv/install.sh "
            "| sh' >&2; exit 3; }\n"
            f'mkdir -p "$HOME/{WSL_DIR}" && cd "$HOME/{WSL_DIR}"\n'
        )
        argv = ["wsl.exe", "-d", self.distro, "--", "bash", "-s"]
        return run(argv, stdin=(prelude + script).encode(), capture=capture, show=False)

    def read(self, path: str) -> bytes:
        """A file under ``~/<WSL_DIR>``."""
        return self.bash(f'cat -- "{path}"\n', capture=True)


@dataclass
class Report:
    rows: list[tuple[str, str, float]] = field(default_factory=list)

    def step(self, name: str, action: Callable[[], object]) -> bool:
        print(f"\n=== {name}", flush=True)
        start = time.monotonic()
        try:
            action()
        except StepFailed as exc:
            self.rows.append((name, f"FAILED: {exc}", time.monotonic() - start))
            return False
        self.rows.append((name, "ok", time.monotonic() - start))
        return True

    def skip(self, name: str, reason: str) -> None:
        self.rows.append((name, f"skipped: {reason}", 0.0))

    def summary(self) -> int:
        print("\n=== Summary")
        width = max(len(name) for name, _, _ in self.rows)
        for name, outcome, seconds in self.rows:
            took = f"{seconds:6.0f}s" if seconds else "       "
            print(f"  {name:<{width}}  {took}  {outcome}")
        failed = [name for name, outcome, _ in self.rows if outcome.startswith("FAILED")]
        return 1 if failed else 0
