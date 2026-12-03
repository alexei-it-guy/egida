import platform


def environment_summary() -> dict[str, str]:
    return {"virtualization": "unknown", "container": "unknown", "kernel": platform.release()}
