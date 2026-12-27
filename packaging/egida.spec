# PyInstaller spec for the standalone `egida` binary: pyinstaller packaging/egida.spec
#
# The catalogue, profiles and report template go under egida/_data, the layout the
# installed wheel uses, so find_project_root finds them inside the bundle.
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_all

root = Path(SPECPATH).parent  # noqa: F821 - defined by PyInstaller

datas = [
    (str(root / "data" / "rules"), "egida/_data/data/rules"),
    (str(root / "profiles"), "egida/_data/profiles"),
    (str(root / "templates"), "egida/_data/templates"),
]
binaries = []
hiddenimports = []
# Textual loads widgets and CSS lazily, Rich its unicode tables, AsyncSSH its
# algorithms, and bcrypt (imported by AsyncSSH only when it decrypts an OpenSSH key):
# collect them whole rather than chase each import.
for package in ("egida", "textual", "rich", "asyncssh", "bcrypt", "pygments"):
    package_datas, package_binaries, package_imports = collect_all(package)
    datas += package_datas
    binaries += package_binaries
    hiddenimports += package_imports
if sys.platform == "win32":
    # AsyncSSH imports these inside a try, only to reach Pageant: name them so the
    # bundle carries them even if the analysis skips the guarded import.
    hiddenimports += ["mmapfile", "win32api", "win32con", "win32timezone", "win32ui"]

analysis = Analysis(  # noqa: F821
    [str(root / "packaging" / "egida_entry.py")],
    pathex=[str(root / "src")],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    excludes=["tkinter", "pytest", "mypy", "ruff"],
)
pyz = PYZ(analysis.pure)  # noqa: F821
exe = EXE(  # noqa: F821
    pyz,
    analysis.scripts,
    analysis.binaries,
    analysis.datas,
    [],
    name="egida",
    console=True,
    upx=False,
)
