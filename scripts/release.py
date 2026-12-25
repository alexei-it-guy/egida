"""Build a release on this machine, as .github/workflows/release.yml does, and publish it.

    python scripts/release.py                      # build v<version> from HEAD
    python scripts/release.py --publish            # then create the GitHub release
    python scripts/release.py --publish --notes N  # with N prepended to the notes

The release is built from the committed tree of --ref (default HEAD, through git archive),
never from the working tree. Into .local-ci/release-<version>/ go:

- the sdist and the wheel, built with Python 3.12 in WSL (Linux, as the CI does) and
  checked by installing the wheel in a clean environment;
- egida-<version>-windows-x86_64.exe, built with PyInstaller here;
- egida-<version>-linux-x86_64, built with PyInstaller in WSL Ubuntu 22.04: a binary
  runs only where glibc is as new as where it was built, so like the CI it uses the
  oldest supported Ubuntu (glibc 2.35; ``wsl --install Ubuntu-22.04`` once);
- SHA256SUMS.

Each binary is smoke-tested outside the source tree, like the CI's binary action. The
macOS binary needs a Mac and is left out; --publish says so at the top of the notes.

--publish needs the tag v<version> on origin, pointing at --ref, and no release for it
yet: push the tag first. It runs gh release create with --generate-notes --verify-tag.
"""

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from _local import (
    BUILD_PYTHON,
    LOCAL,
    ROOT,
    WINDOWS,
    WSL_DIR,
    Report,
    StepFailed,
    Wsl,
    committed_tar,
    extract,
    package_version,
    run,
    tool,
    venv,
)

ASSETS = {"windows": "windows-x86_64", "linux": "linux-x86_64"}
#: Ubuntu 22.04, the CI's Linux binary runner: the binary needs this glibc or newer.
LINUX_DISTRO = "Ubuntu-22.04"
MAX_GLIBC = (2, 35)
MACOS_NOTE = (
    "> The macOS binary is not included: this release was built without GitHub Actions, "
    "on Windows and Linux. Install the wheel with pipx on macOS."
)


def smoke(binary: Path, version: str) -> None:
    """What the CI's binary action checks, run outside the source tree."""
    with tempfile.TemporaryDirectory() as folder:
        cwd = Path(folder)
        reported = run([binary, "version"], cwd=cwd, capture=True).decode().strip()
        if reported != version:
            raise StepFailed(f"{binary.name} reports version {reported!r}, not {version}")
        if b"ssh." not in run([binary, "rules", "list"], cwd=cwd, capture=True):
            raise StepFailed(f"{binary.name} lists no ssh rules")
        rule = run([binary, "rules", "show", "kernel.aslr-enabled"], cwd=cwd, capture=True)
        if json.loads(rule)["id"] != "kernel.aslr-enabled":
            raise StepFailed(f"{binary.name} shows the wrong rule")


def windows_binary(tar: bytes, version: str, out: Path) -> None:
    tree = LOCAL / "release-windows"
    extract(tar, tree)
    python = venv(LOCAL / f"windows-bin-py{BUILD_PYTHON}", BUILD_PYTHON)
    install = ["uv", "pip", "install", "--quiet", "--python", python]
    run([*install, "--reinstall-package", "egida", ".", "pyinstaller>=6.0"], cwd=tree)
    run([tool(python, "pyinstaller"), "packaging/egida.spec", "--noconfirm"], cwd=tree)
    binary = out / f"egida-{version}-{ASSETS['windows']}.exe"
    shutil.copy2(tree / "dist" / "egida.exe", binary)
    smoke(binary, version)


def check_glibc(wsl: Wsl, allow_newer: bool) -> None:
    text = wsl.bash("getconf GNU_LIBC_VERSION\n", capture=True).decode().split()[-1]
    found = tuple(int(part) for part in text.split(".")[:2])
    if found > MAX_GLIBC and not allow_newer:
        oldest = ".".join(map(str, MAX_GLIBC))
        raise StepFailed(
            f"{wsl.distro} has glibc {text}: its binary would not run where glibc is older "
            f"(the CI builds on glibc {oldest}). Use --distro {LINUX_DISTRO}, or "
            "--allow-newer-glibc"
        )


def linux_dist_and_binary(wsl: Wsl, tar: bytes, version: str, out: Path) -> None:
    wsl.put(tar, "release")
    asset = f"egida-{version}-{ASSETS['linux']}"
    wsl.bash(
        f"""venv="$HOME/{WSL_DIR}/linux-bin-py{BUILD_PYTHON}"
[ -x "$venv/bin/python" ] || uv venv --quiet --python {BUILD_PYTHON} "$venv"
# Outside the tree: uv build writes a .gitignore into its output folder, and anything
# inside the tree would end up in the sdist.
out="$HOME/{WSL_DIR}/release-out"
rm -rf "$out"
cd release
uv build --quiet --python {BUILD_PYTHON} --out-dir "$out"
# The wheel in a clean environment, run outside the tree: its version and catalogue.
clean="$(mktemp -d)"
uv venv --quiet --python {BUILD_PYTHON} "$clean/venv"
uv pip install --quiet --python "$clean/venv/bin/python" "$out"/*.whl
(cd "$clean" && test "$(venv/bin/egida version)" = "{version}" \\
  && venv/bin/egida rules list | grep -q "ssh\\.")
rm -rf "$clean"
uv pip install --quiet --python "$venv/bin/python" --reinstall-package egida . "pyinstaller>=6.0"
"$venv/bin/pyinstaller" packaging/egida.spec --noconfirm
cp dist/egida "$out/{asset}"
# The binary action's smoke test.
cd "$(mktemp -d)"
test "$("$out/{asset}" version)" = "{version}"
"$out/{asset}" rules list | grep -q "ssh\\."
"$out/{asset}" rules show kernel.aslr-enabled | grep -q '"kernel.aslr-enabled"'
ls "$out"
"""
    )
    names = wsl.bash("ls release-out\n", capture=True).decode().split()
    expected = {f"egida-{version}.tar.gz", f"egida-{version}-py3-none-any.whl", asset}
    if set(names) != expected:
        raise StepFailed(f"WSL built {sorted(names)}, expected {sorted(expected)}")
    for name in names:
        (out / name).write_bytes(wsl.read(f"release-out/{name}"))
    (out / asset).chmod(0o755)


def checksums(out: Path) -> None:
    lines = [
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
        for path in sorted(out.iterdir())
        if path.name != "SHA256SUMS"
    ]
    (out / "SHA256SUMS").write_bytes("".join(lines).encode())
    print("".join(lines), end="")


def check_tag(tag: str, ref: str) -> None:
    commit = run(["git", "rev-parse", f"{ref}^{{commit}}"], cwd=ROOT, capture=True, show=False)
    remote = run(["git", "ls-remote", "--tags", "origin", tag, f"{tag}^{{}}"], cwd=ROOT,
                 capture=True).decode().split()  # fmt: skip
    if commit.decode().strip() not in remote[::2]:
        raise StepFailed(f"push the tag first: {tag} on origin does not point at {ref}")
    exists = subprocess.run(["gh", "release", "view", tag], cwd=ROOT, capture_output=True)
    if exists.returncode == 0:
        raise StepFailed(f"the release {tag} already exists")


def publish(tag: str, out: Path, notes: Path | None, macos: bool) -> None:
    files = sorted(out.iterdir())
    run(
        ["gh", "release", "create", tag, *files, "--title", f"EGIDA {tag}",
         "--generate-notes", "--verify-tag"],
        cwd=ROOT,
    )  # fmt: skip
    top = [] if macos else [MACOS_NOTE]
    if notes:
        top.insert(0, notes.read_text(encoding="utf-8").strip())
    if top:
        body = run(["gh", "release", "view", tag, "--json", "body", "-q", ".body"],
                   cwd=ROOT, capture=True, show=False).decode()  # fmt: skip
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "notes.md"
            path.write_bytes(("\n\n".join([*top, body])).encode())
            run(["gh", "release", "edit", tag, "--notes-file", path], cwd=ROOT, capture=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--ref", default="HEAD", help="commit or tag to build (HEAD)")
    parser.add_argument("--distro", default=LINUX_DISTRO, help="WSL distribution for Linux")
    parser.add_argument(
        "--allow-newer-glibc", action="store_true", help="build Linux on a newer glibc"
    )
    parser.add_argument("--publish", action="store_true", help="create the GitHub release")
    parser.add_argument("--notes", type=Path, help="markdown to put at the top of the notes")
    args = parser.parse_args()
    if not WINDOWS:
        print("release.py builds the Windows binary here and Linux in WSL: run it on Windows")
        return 2
    init = run(["git", "show", f"{args.ref}:src/egida/__init__.py"], cwd=ROOT, capture=True)
    version = package_version(init.decode())
    tag = f"v{version}"
    out = LOCAL / f"release-{version}"
    print(f"EGIDA {version} from {args.ref} into {out}")
    report = Report()
    if args.publish and not report.step(f"tag {tag} on origin", lambda: check_tag(tag, args.ref)):
        return report.summary()
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    tar = committed_tar(args.ref)
    wsl = Wsl(args.distro)
    built = [
        report.step(f"glibc of WSL {args.distro}",
                    lambda: check_glibc(wsl, args.allow_newer_glibc))
        and report.step("sdist, wheel and Linux binary (WSL)",
                        lambda: linux_dist_and_binary(wsl, tar, version, out)),
        report.step("Windows binary", lambda: windows_binary(tar, version, out)),
    ]  # fmt: skip
    if all(built):
        report.step("SHA256SUMS", lambda: checksums(out))
        report.skip("macOS binary", "needs a Mac")
        if args.publish:
            report.step(f"publish {tag}", lambda: publish(tag, out, args.notes, macos=False))
        else:
            report.skip("publish", f"without --publish; files in {out}")
    return report.summary()


if __name__ == "__main__":
    sys.exit(main())
