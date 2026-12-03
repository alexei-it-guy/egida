import platform
import sys


def workstation_info() -> dict[str, str]:
    return {
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "python": sys.version.split()[0],
        "hostname": platform.node(),
    }


def linux_identity() -> tuple[str, str]:
    try:
        data = open("/etc/os-release", encoding="utf-8").read().splitlines()
        values = dict(line.split("=", 1) for line in data if "=" in line)
        name = values.get("ID", "unknown").strip('"')
        version = values.get("VERSION_ID", "unknown").strip('"')
        return name, version
    except OSError:
        return "unknown", "unknown"
