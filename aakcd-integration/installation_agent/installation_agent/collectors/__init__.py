"""Pick the persistence collector for the operating system the agent runs on."""
import sys


def platform_name() -> str:
    return "windows" if sys.platform.startswith("win") else "linux"


def collect_all() -> dict:
    if platform_name() == "windows":
        from .windows import collect_all as collect
    else:
        from .linux import collect_all as collect
    return collect()
