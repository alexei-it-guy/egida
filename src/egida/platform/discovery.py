"""Read-only discovery of the audited host.

Discovery runs a fixed set of unprivileged commands through the same executor as the
audit, so for SSH targets every fact describes the *remote* host, never the workstation.
"""

from egida.core.models import TargetFacts
from egida.evidence.sanitizer import sanitize
from egida.execution.base import ExecutionResult, Executor, gather_limited
from egida.execution.command import DISCOVERY_COMMANDS, KNOWN_TOOLS, TOOL_DIRECTORIES

DISCOVERY_TIMEOUT = 10.0


def parse_os_release(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def parse_tool_paths(text: str) -> dict[str, str]:
    """Map each known tool to its absolute path, honouring the fixed PATH order.

    ``ls`` prints a ``<directory>:`` header before each listing and may sort the
    directories, so the preferred location is chosen by ``TOOL_DIRECTORIES`` order.
    """
    locations: dict[str, set[str]] = {}
    directory: str | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.endswith(":") and line.startswith("/"):
            directory = line[:-1]
            continue
        if line in KNOWN_TOOLS:
            locations.setdefault(line, set()).add(directory or "")
    paths: dict[str, str] = {}
    for tool, directories in locations.items():
        preferred = next((item for item in TOOL_DIRECTORIES if item in directories), None)
        if preferred:
            paths[tool] = f"{preferred}/{tool}"
    return paths


def parse_tool_inventory(text: str) -> list[str]:
    found = {
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.rstrip().endswith(":")
    }
    return sorted(found & KNOWN_TOOLS)


def _package_manager(tools: list[str]) -> str | None:
    for tool, manager in (("dpkg-query", "dpkg"), ("rpm", "rpm"), ("apk", "apk")):
        if tool in tools:
            return manager
    return None


def _value(result: ExecutionResult) -> str | None:
    if result.return_code != 0 or result.timed_out or result.transport_error:
        return None
    value = result.stdout.strip()
    return value or None


def _describe_failure(name: str, result: ExecutionResult) -> str:
    if result.timed_out:
        reason = "timed out"
    elif result.transport_error:
        reason = result.transport_error
    elif result.unavailable:
        reason = "command not available"
    else:
        reason = f"exit code {result.return_code}"
    return sanitize(f"discovery {name}: {reason}")


async def discover(executor: Executor) -> TargetFacts:
    """Collect facts; failures are recorded, never raised, and never guessed."""
    facts = TargetFacts(host_key_fingerprint=executor.host_key_fingerprint)
    names = list(DISCOVERY_COMMANDS)
    outcomes = await gather_limited(
        executor.run(DISCOVERY_COMMANDS[name], timeout=DISCOVERY_TIMEOUT) for name in names
    )
    results = dict(zip(names, outcomes, strict=True))

    for name in ("uid", "user", "os_release", "kernel", "tool_inventory"):
        result = results[name]
        # Some ls implementations return 1 or 2 for missing directories while listing others.
        tolerated = name == "tool_inventory" and result.return_code in {1, 2} and result.stdout
        if _value(result) is None and not tolerated:
            facts.discovery_errors.append(_describe_failure(name, result))

    uid = _value(results["uid"])
    if uid is not None and uid.isdigit():
        facts.uid = int(uid)
    facts.user = _value(results["user"])
    facts.kernel = _value(results["kernel"])
    facts.architecture = _value(results["architecture"])
    facts.hostname = _value(results["hostname"])

    os_release_text = _value(results["os_release"])
    if os_release_text:
        os_release = parse_os_release(os_release_text)
        facts.distribution_id = os_release.get("ID", "").lower() or None
        facts.distribution_version = os_release.get("VERSION_ID") or None
        facts.distribution_like = os_release.get("ID_LIKE", "").lower().split()
        facts.distribution_name = os_release.get("PRETTY_NAME") or None

    inventory = results["tool_inventory"]
    if inventory.stdout.strip() and inventory.return_code in {0, 1, 2}:
        facts.tools_probed = True
        facts.available_tools = parse_tool_inventory(inventory.stdout)
        facts.tool_paths = parse_tool_paths(inventory.stdout)
        facts.package_manager = _package_manager(facts.available_tools)

    if results["systemd_runtime"].return_code == 0:
        facts.init_system = "systemd"
    elif results["openrc_runtime"].return_code == 0:
        facts.init_system = "openrc"
    elif results["systemd_runtime"].return_code == 1:
        facts.init_system = "other"

    virtualization = results["virtualization"]
    if virtualization.return_code in {0, 1} and virtualization.stdout.strip():
        facts.virtualization = virtualization.stdout.strip()
    return facts
