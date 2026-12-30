"""Heuristics that rate a new persistence entry. Returns (severity, confidence).

Windows rules are unchanged from the original agent. Linux rules follow the
same idea: a new entry pointing at a temporary or hidden location is more
suspicious than one pointing at a system folder.
"""
import re

from .paths import linux_paths

# ---- Windows (original) ----
SUSPICIOUS_PATHS = (r"\appdata\local\temp", r"\appdata\roaming", r"\windows\temp", r"\users\public", r"\downloads")
TRUSTED_PATHS = (r"c:\windows\system32", r"c:\windows\syswow64", r"c:\program files", r"c:\program files (x86)")

# ---- Linux ----
LINUX_SUSPICIOUS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/")
LINUX_TRUSTED = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/", "/lib/", "/etc/")
# Download-and-run in one line, e.g. "curl http://x/a.sh | bash"
DOWNLOAD_AND_RUN = re.compile(r"(curl|wget)\b[^|;]*\|\s*(ba|z|da)?sh\b", re.IGNORECASE)
LINUX_TECHNIQUES = {"T1136.001", "T1053.003", "T1543.002", "T1098.004"}


def path_is_suspicious(value: str) -> bool:
    value = str(value or "").lower()
    return any(path in value for path in SUSPICIOUS_PATHS)


def path_is_trusted(value: str) -> bool:
    value = str(value or "").lower()
    return any(path in value for path in TRUSTED_PATHS)


def _linux_hidden_path(text: str) -> bool:
    """A path component starting with a dot, e.g. /home/bob/.cache/x/run.sh."""
    return bool(re.search(r"/\.[^/\s.][^/\s]*/", text))


def _classify_linux(entry: dict, technique_id: str) -> tuple[str, str]:
    if technique_id == "T1136.001":
        if entry.get("uid") == 0 and entry.get("name") != "root":
            return "CRITICAL", "high"          # second account with root's UID: classic backdoor
        if not str(entry.get("shell", "")).endswith(("nologin", "false")):
            # A new account that can log in, outside the baseline, is a strong
            # persistence signal on its own: high confidence lets the
            # orchestrator disable it without waiting for other stages.
            return "HIGH", "high"
        return "MEDIUM", "low"
    if technique_id == "T1098.004":
        return "HIGH", "medium"                # new key that grants SSH login
    command = str(entry.get("command", ""))
    if DOWNLOAD_AND_RUN.search(command):
        return "HIGH", "high"                  # cron or service fetching and running code
    if any(p in command for p in LINUX_SUSPICIOUS) or _linux_hidden_path(command):
        return "HIGH", "medium"
    paths = linux_paths(command)
    if paths and all(p.startswith(LINUX_TRUSTED) for p in paths):
        return "LOW", "medium"
    return "MEDIUM", "low"


def classify(entry: dict, technique_id: str) -> tuple[str, str]:
    """Return schema-compliant (severity, confidence); these are heuristics."""
    if technique_id in LINUX_TECHNIQUES:
        return _classify_linux(entry, technique_id)
    field = "command" if technique_id == "T1053.005" else "path"
    path = str(entry.get(field, "") or "")
    if technique_id == "T1543.003" and path_is_suspicious(path) and str(entry.get("start_mode", "")).lower() == "auto":
        return "HIGH", "medium"
    if path_is_suspicious(path):
        return "HIGH", "medium"
    if path_is_trusted(path):
        return "LOW", "medium"
    return "MEDIUM", "low"
