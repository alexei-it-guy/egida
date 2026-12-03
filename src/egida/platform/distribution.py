from egida.platform.detection import linux_identity


def current_distribution() -> str:
    name, version = linux_identity()
    return f"{name} {version}"
