"""Lab targets for system tests, read from the environment or the git-ignored ``.env``.

Nothing here runs unless ``EGIDA_LAB`` names the targets, e.g. ``EGIDA_LAB=FEDORA,ALPINE``.
For each NAME the variables are ``NAME_IP`` (required), ``NAME_PORT``, ``NAME_KEY`` and a
login: ``NAME_ADMIN_USER``/``NAME_ADMIN_PASSWORD`` when set (an administrator with sudo,
preferred), else ``NAME_USER``/``NAME_PASSWORD``. The password also answers sudo.

Tests that change the host also need ``EGIDA_LAB_CHANGES=1``; each one leaves the host as
it found it and checks that it did. They refuse bare metal (``systemd-detect-virt`` says
``none``), such as the hypervisor that runs the lab VMs, unless ``EGIDA_LAB_BARE_METAL=1``.
The host key must already be trusted in EGIDA's store (enroll it from the TUI): these tests
never accept a key.
"""

import os
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from egida.core.models import AuditTarget, TargetKind
from egida.core.orchestrator import connect
from egida.execution.base import Executor
from egida.execution.ssh import DEFAULT_KNOWN_HOSTS
from egida.remediation.lockout import Reconnect
from egida.remediation.session import Login

ROOT = Path(__file__).parents[2]


def _dotenv(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.exists():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        positions = [position for position in (line.find("="), line.find(":")) if position > 0]
        if not positions:
            continue
        key, value = line[: min(positions)], line[min(positions) + 1 :]
        values[key.strip()] = value.strip().strip("'\"")
    return values


def _settings() -> dict[str, str]:
    return {**_dotenv(ROOT / ".env"), **os.environ}


@dataclass
class LabTarget:
    name: str
    target: AuditTarget
    #: Out of the repr: pytest prints fixtures in tracebacks.
    password: str | None = field(repr=False)
    changes_allowed: bool = False
    bare_metal_allowed: bool = False

    @property
    def auth(self) -> str:
        return "key" if self.target.key_filename else "password"

    async def open(self) -> Executor:
        return await connect(self.target, allow_agent=False, password=self.password)

    def reader(self, _prompt: str) -> str:
        if self.password is None:
            raise EOFError("no sudo password configured")
        return self.password

    def reconnect(self) -> Reconnect:
        async def probe() -> str | None:
            try:
                executor = await self.open()
            except Exception as exc:
                return str(exc) or type(exc).__name__
            try:
                result = await executor.run("id -u", timeout=self.target.timeout)
                return None if result.return_code == 0 else f"id -u: {result.return_code}"
            finally:
                await executor.close()

        return probe

    def login(self, reconnect: Reconnect | None = None, seconds: int = 120) -> Login:
        return Login(
            reconnect=reconnect or self.reconnect(),
            user=self.target.user,
            auth=self.auth,
            watchdog_seconds=seconds,
        )

    def __str__(self) -> str:
        return self.name


def lab_targets() -> list[LabTarget]:
    settings = _settings()
    names = [item.strip().upper() for item in settings.get("EGIDA_LAB", "").split(",")]
    targets = []
    for name in filter(None, names):
        host = settings.get(f"{name}_IP")
        if not host:
            continue
        admin = settings.get(f"{name}_ADMIN_USER")
        user = admin or settings.get(f"{name}_USER") or "root"
        password = settings.get(f"{name}_ADMIN_PASSWORD" if admin else f"{name}_PASSWORD")
        key = settings.get(f"{name}_KEY")
        targets.append(
            LabTarget(
                name=name.lower(),
                target=AuditTarget(
                    kind=TargetKind.SSH,
                    host=host,
                    user=user,
                    port=int(settings.get(f"{name}_PORT", "22")),
                    known_hosts=str(DEFAULT_KNOWN_HOSTS),
                    key_filename=str(Path(key).expanduser()) if key else None,
                    timeout=15,
                ),
                password=password or None,
                changes_allowed=settings.get("EGIDA_LAB_CHANGES") == "1",
                bare_metal_allowed=settings.get("EGIDA_LAB_BARE_METAL") == "1",
            )
        )
    return targets


def pytest_generate_tests(metafunc: pytest.Metafunc) -> None:
    if "lab" in metafunc.fixturenames:
        targets = lab_targets()
        metafunc.parametrize(
            "lab",
            targets or [pytest.param(None, marks=pytest.mark.skip(reason="EGIDA_LAB not set"))],
            ids=[str(target) for target in targets] or ["no-lab"],
        )


@pytest.fixture
def changes(lab: LabTarget) -> Iterator[None]:
    if not lab.changes_allowed:
        pytest.skip("changes the host: set EGIDA_LAB_CHANGES=1")
    yield
