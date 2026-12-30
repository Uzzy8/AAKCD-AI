"""Collect Linux persistence entries for the baseline comparison.

Each collector returns a list of plain dicts. The agent saves a baseline of
these on a known-good system, then reports any entry that appears later.
Needs root to read other users' crontabs and authorized_keys files.
"""
from __future__ import annotations

import glob
import hashlib
import os
import re

PASSWD = "/etc/passwd"
NO_LOGIN_SHELLS = ("nologin", "false", "sync", "halt", "shutdown")


def _read_lines(path: str) -> list[str]:
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read().splitlines()
    except (FileNotFoundError, PermissionError, IsADirectoryError):
        return []


def get_accounts(passwd: str = PASSWD) -> list[dict]:
    """Local accounts people can use (T1136.001): UID 0, or UID 1000 and up."""
    entries = []
    for line in _read_lines(passwd):
        parts = line.split(":")
        if len(parts) < 7 or line.startswith("#"):
            continue
        name, _, uid, gid, _, home, shell = parts[:7]
        try:
            uid_number = int(uid)
        except ValueError:
            continue
        if uid_number == 0 or 1000 <= uid_number < 65534:
            entries.append({"name": name, "uid": uid_number, "gid": int(gid) if gid.isdigit() else gid,
                            "home": home, "shell": shell})
    return entries


def _cron_files() -> list[str]:
    files = ["/etc/crontab"] + sorted(glob.glob("/etc/cron.d/*"))
    files += sorted(glob.glob("/var/spool/cron/crontabs/*")) + sorted(glob.glob("/var/spool/cron/*"))
    return [f for f in files if os.path.isfile(f)]


def get_cron_jobs(files: list[str] | None = None) -> list[dict]:
    """Cron job lines (T1053.003). Keyed by file and line text, not line number."""
    entries = []
    for path in files if files is not None else _cron_files():
        for line in _read_lines(path):
            text = line.strip()
            if not text or text.startswith("#") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", text):
                continue  # blank, comment or variable such as PATH=
            entries.append({"source": path, "command": text})
    return entries


def get_systemd_services(directory: str = "/etc/systemd/system") -> list[dict]:
    """Service unit files added by an admin or attacker (T1543.002)."""
    entries = []
    for unit in sorted(glob.glob(os.path.join(directory, "*.service"))):
        if os.path.islink(unit):
            continue  # links point at packaged units, not new ones
        commands = [line.split("=", 1)[1].strip() for line in _read_lines(unit)
                    if line.strip().startswith("ExecStart=")]
        entries.append({"name": os.path.basename(unit), "unit_file": unit,
                        "command": " ; ".join(commands)})
    return entries


def get_authorized_keys(passwd: str = PASSWD) -> list[dict]:
    """SSH public keys that grant login (T1098.004)."""
    homes = {"root": "/root"}
    for account in get_accounts(passwd):
        homes[account["name"]] = account["home"]
    entries = []
    for user, home in sorted(homes.items()):
        path = os.path.join(home, ".ssh", "authorized_keys")
        for line in _read_lines(path):
            text = line.strip()
            if not text or text.startswith("#"):
                continue
            fields = text.split()
            entries.append({
                "user": user,
                "source": path,
                "key_type": next((f for f in fields if f.startswith(("ssh-", "ecdsa-", "sk-"))), "unknown"),
                "key_sha256": hashlib.sha256(text.encode()).hexdigest()[:16],
                "comment": fields[-1] if len(fields) >= 3 else "",
            })
    return entries


def collect_all() -> dict:
    """Return the current Linux persistence snapshot, keyed by MITRE technique."""
    return {
        "T1136.001": get_accounts(),
        "T1053.003": get_cron_jobs(),
        "T1543.002": get_systemd_services(),
        "T1098.004": get_authorized_keys(),
    }
