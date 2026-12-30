"""Pull a clean, quarantinable file path out of a persistence entry.

A cron line or service command such as "*/5 * * * * root /tmp/.x/beacon.sh"
or '"C:\\Users\\Public\\upd.exe" /silent' is not itself a path. The response
orchestrator's quarantine-file needs the payload's absolute path, so this
finds it and skips system folders the orchestrator would refuse to touch.
"""
import re

# Linux folders the orchestrator never quarantines (matches responder.PROTECTED_PATHS)
PROTECTED_LINUX = ("/bin", "/sbin", "/usr", "/lib", "/etc", "/boot", "/var/ossec")
PROTECTED_WINDOWS = ("c:\\windows\\", "c:\\program files")

# A path starts a word: at the start, after whitespace, "=" or a quote.
# This skips cron steps like "*/5" and redirects like ">/dev/null".
_LINUX_PATH = re.compile(r"(?:^|(?<=[\s=\"']))(/[^\s'\";|&<>()]+)")
_WINDOWS_QUOTED = re.compile(r'"([A-Za-z]:\\[^"]+)"')
_WINDOWS_BARE = re.compile(r"([A-Za-z]:\\[^\s\"]+?\.(?:exe|dll|bat|cmd|ps1|vbs|js|scr))\b", re.IGNORECASE)


def linux_paths(text: str) -> list[str]:
    return _LINUX_PATH.findall(str(text or ""))


def payload_path(text: str) -> str | None:
    """Best absolute path to quarantine, or None if there is no safe one."""
    text = str(text or "")
    windows = _WINDOWS_QUOTED.findall(text) or _WINDOWS_BARE.findall(text)
    for path in windows:
        if not path.lower().startswith(PROTECTED_WINDOWS):
            return path
    for path in linux_paths(text):
        if not path.startswith(PROTECTED_LINUX) and not path.startswith("/dev/null"):
            return path
    return None
