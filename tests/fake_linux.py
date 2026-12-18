"""A stateful fake Linux host for apply-mode tests: files, modes and kernel parameters.

It understands the discovery commands, the read commands fix handlers use and every
apply operation, and changes its state the way the real programs would.
"""

import shlex
from dataclasses import dataclass

from egida.execution.base import ENVIRONMENT_PREFIX, ExecutionResult, Executor
from egida.privileges.sudo import NONINTERACTIVE_PREFIX, PASSWORD_PREFIX
from tests.fakes import DEBIAN_OS_RELEASE

TOOLS = "/usr/bin:\ncat\ngetent\nid\nstat\nsudo\nsysctl\ntest\nuname\n"


@dataclass
class File:
    content: str
    mode: str = "644"


def _mode(value: str) -> str:
    return format(int(value, 8), "o")


def _ok(stdout: str = "") -> ExecutionResult:
    return ExecutionResult(command="", stdout=stdout, return_code=0)


def _error(stderr: str, code: int = 1) -> ExecutionResult:
    return ExecutionResult(command="", stderr=stderr, return_code=code)


class FakeLinux(Executor):
    remote = True
    host_key_fingerprint = "ssh-ed25519 SHA256:fake"

    def __init__(
        self,
        files: dict[str, File] | None = None,
        sysctl: dict[str, str] | None = None,
        *,
        uid: int = 0,
        sudo: str | None = None,
        sudo_password: str | None = None,
        failing: tuple[str, ...] = (),
        frozen_sysctl: tuple[str, ...] = (),
    ) -> None:
        self.files = dict(files or {})
        self.sysctl = dict(sysctl or {})
        self.dirs: set[str] = set()
        self.uid = uid
        #: None (no sudo), "nopasswd" or "password".
        self.sudo = sudo
        self.sudo_password = sudo_password
        self.failing = failing
        self.frozen_sysctl = frozen_sysctl
        self.commands: list[str] = []
        self.stdins: dict[str, str] = {}

    async def run(
        self, command: str, *, timeout: float = 10.0, stdin: str | None = None
    ) -> ExecutionResult:
        self.commands.append(command)
        result = self._dispatch(command, stdin)
        return result.model_copy(update={"command": command})

    def _dispatch(self, command: str, stdin: str | None) -> ExecutionResult:
        bare = command.removeprefix(ENVIRONMENT_PREFIX + " ")
        if bare == "sudo -n -v":
            return _ok() if self.sudo == "nopasswd" else _error("sudo: a password is required")
        if bare == "sudo -n -l":
            return _error("sudo: a password is required")
        if bare.startswith(NONINTERACTIVE_PREFIX):
            if self.sudo != "nopasswd":
                return _error("sudo: a password is required")
            bare = bare.removeprefix(NONINTERACTIVE_PREFIX)
        elif bare == "sudo -S -p '' -v" or bare.startswith(PASSWORD_PREFIX):
            secret = f"{self.sudo_password}\n"
            if self.sudo != "password" or not (stdin or "").startswith(secret):
                return _error("sudo: 1 incorrect password attempt")
            stdin = (stdin or "")[len(secret) :] or None
            if bare == "sudo -S -p '' -v":
                return _ok()
            bare = bare.removeprefix(PASSWORD_PREFIX)
        if stdin is not None:
            self.stdins[bare] = stdin
        if any(bare.startswith(prefix) for prefix in self.failing):
            return _error("simulated failure")
        return self._program(shlex.split(bare), stdin)

    def _program(self, argv: list[str], stdin: str | None) -> ExecutionResult:
        match argv:
            case ["id", "-u"]:
                return _ok(f"{self.uid}\n")
            case ["id", "-un"]:
                return _ok("root\n" if self.uid == 0 else "admin\n")
            case ["uname", flag]:
                return _ok({"-r": "6.1.0-18-amd64\n", "-m": "x86_64\n", "-n": "web01\n"}[flag])
            case ["ls", "-1", "--", *_]:
                return ExecutionResult(command="", stdout=TOOLS, return_code=2)
            case ["test", "-d", "/run/systemd/system"]:
                return _ok()
            case ["cat", "--", "/etc/os-release"]:
                return _ok(DEBIAN_OS_RELEASE)
            case ["cat", "--", path] if path.startswith("/proc/sys/"):
                key = path.removeprefix("/proc/sys/").replace("/", ".")
                if key in self.sysctl:
                    return _ok(self.sysctl[key] + "\n")
                return _error(f"cat: {path}: No such file or directory")
            case ["cat", "--", path]:
                if path in self.files:
                    return _ok(self.files[path].content)
                return _error(f"cat: {path}: No such file or directory")
            case ["stat", "-c", "%a", "--", path] | ["stat", "-L", "-c", "%a", "--", path]:
                if path in self.files:
                    return _ok(self.files[path].mode + "\n")
                return _error(f"stat: cannot statx '{path}': No such file or directory")
            case ["sysctl", "-n", key]:
                if key in self.sysctl:
                    return _ok(self.sysctl[key] + "\n")
                return _error(f"sysctl: cannot stat /proc/sys/{key}", 255)
            case ["sysctl", "-w", assignment]:
                key, value = assignment.split("=", 1)
                if key not in self.sysctl:
                    return _error(f"sysctl: cannot stat /proc/sys/{key}", 255)
                if key not in self.frozen_sysctl:
                    self.sysctl[key] = value
                return _ok(f"{key} = {value}\n")
            case ["mkdir", "-p", "-m", "0700", "--", path]:
                self.dirs.add(path)
                return _ok()
            case ["cp", "-a", "--", source, target]:
                if source not in self.files:
                    return _error(f"cp: cannot stat '{source}': No such file or directory")
                parent = target.rsplit("/", 1)[0]
                if parent.startswith("/var/backups/egida/") and parent not in self.dirs:
                    return _error(f"cp: cannot create regular file '{target}'")
                self.files[target] = File(self.files[source].content, self.files[source].mode)
                return _ok()
            case ["tee", "--", path]:
                mode = self.files[path].mode if path in self.files else "644"
                self.files[path] = File(stdin or "", mode)
                return _ok(stdin or "")
            case ["chmod", mode, "--", path]:
                if path not in self.files:
                    return _error(f"chmod: cannot access '{path}': No such file or directory")
                self.files[path].mode = _mode(mode)
                return _ok()
            case ["mv", "-f", "--", source, target]:
                if source not in self.files:
                    return _error(f"mv: cannot stat '{source}': No such file or directory")
                self.files[target] = self.files.pop(source)
                return _ok()
            case ["rm", "-f", "--", path]:
                self.files.pop(path, None)
                return _ok()
        return _error("command not found", 127)
