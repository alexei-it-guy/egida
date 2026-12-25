"""Run the CI checks on this machine: what .github/workflows/ci.yml runs, without Actions.

    python scripts/check.py                  # Windows and WSL, Python 3.12 and 3.13
    python scripts/check.py --no-wsl         # this machine only
    python scripts/check.py --python 3.12    # one version

For each Python version, on this machine and in a WSL distribution (Linux): ruff check,
ruff format --check, mypy src and pytest, in a uv environment with ``.[dev]`` installed
editable. Then the wheel is built and installed in a clean environment, as the CI's build
job does. The checks see the working tree as it is, uncommitted changes included. macOS
is not covered: that needs a Mac.

Needs uv here and in the WSL distribution. Exits non-zero if any check fails.
"""

import argparse
import sys
import tempfile
from pathlib import Path

from _local import (
    LOCAL,
    ROOT,
    VERSIONS,
    WINDOWS,
    WSL_DIR,
    WSL_DISTRO,
    Report,
    StepFailed,
    Wsl,
    run,
    tool,
    venv,
    working_tree_tar,
)

LINT = (("ruff", "check", "."), ("ruff", "format", "--check", "."), ("mypy", "src"))


def host_checks(version: str) -> None:
    name = "windows" if WINDOWS else sys.platform
    python = venv(LOCAL / f"{name}-py{version}", version)
    run(["uv", "pip", "install", "--quiet", "--python", python, "-e", ".[dev]"], cwd=ROOT)
    for command, *args in LINT:
        run([tool(python, command), *args], cwd=ROOT)
    # tests/system needs lab hosts (EGIDA_LAB) and skips itself without them.
    run([python, "-m", "pytest", "-q", "-p", "no:cacheprovider"], cwd=ROOT)


def build_and_install() -> None:
    dist = LOCAL / "check-dist"
    for old in dist.glob("*"):
        old.unlink()
    run(["uv", "build", "--quiet", "--python", VERSIONS[0], "--out-dir", dist], cwd=ROOT)
    (wheel,) = dist.glob("*.whl")
    with tempfile.TemporaryDirectory() as folder:
        python = venv(Path(folder) / "venv", VERSIONS[0])
        run(["uv", "pip", "install", "--quiet", "--python", python, wheel])
        # Outside the checkout, so the catalogue must come from the wheel.
        egida = tool(python, "egida")
        run([egida, "--help"], cwd=Path(folder), capture=True)
        rules = run([egida, "rules", "list"], cwd=Path(folder), capture=True)
        if b"ssh." not in rules:
            raise StepFailed("egida rules list shows no ssh rules")
        check = (
            "from egida.rules.catalogue import PACKAGE_DATA as d; "
            "assert (d / 'templates/reports/report.html.j2').is_file()"
        )
        run([python, "-c", check], cwd=Path(folder))


def wsl_checks(wsl: Wsl, version: str) -> None:
    lint = "\n".join(" ".join(command) for command in LINT)
    wsl.bash(
        f"""venv="$HOME/{WSL_DIR}/linux-py{version}"
[ -x "$venv/bin/python" ] || uv venv --quiet --python {version} "$venv"
cd check
uv pip install --quiet --python "$venv/bin/python" -e ".[dev]"
. "$venv/bin/activate"
{lint}
python -m pytest -q -p no:cacheprovider
"""
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--python", action="append", choices=VERSIONS, help="repeatable")
    parser.add_argument("--no-wsl", action="store_true", help="skip the Linux checks")
    parser.add_argument("--distro", default=WSL_DISTRO, help="WSL distribution")
    args = parser.parse_args()
    versions = args.python or list(VERSIONS)
    host = "Windows" if WINDOWS else sys.platform
    report = Report()
    for version in versions:
        report.step(f"{host}, Python {version}", lambda v=version: host_checks(v))
    report.step("build and install the wheel", build_and_install)
    if not WINDOWS:
        report.skip("Linux (WSL)", "not on Windows")
    elif args.no_wsl:
        report.skip("Linux (WSL)", "--no-wsl")
    else:
        wsl = Wsl(args.distro)
        copied = report.step(
            f"copy the working tree to WSL {args.distro}",
            lambda: wsl.put(working_tree_tar(), "check"),
        )
        for version in versions if copied else []:
            report.step(f"Linux (WSL), Python {version}", lambda v=version: wsl_checks(wsl, v))
    return report.summary()


if __name__ == "__main__":
    sys.exit(main())
