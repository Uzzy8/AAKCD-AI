"""One way for every AAKCD agent to hand an alert to Wazuh.

Each agent builds an Alert (shared/alert_schema.py) or a plain dict and calls
emit(alert). emit() checks the alert against the team contract, then appends
it as one JSON line to the file the victim's Wazuh agent watches. A broken
alert raises AlertError instead of reaching Wazuh, so mistakes show up while
testing rather than as silent "no response" in the orchestrator.

The log path defaults to /var/log/aakcd/alerts.json. Set AAKCD_ALERT_LOG to
write somewhere else (tests, or running without root).
"""
from __future__ import annotations

import ipaddress
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_LOG = "/var/log/aakcd/alerts.json"

# Agents in one process (run_agents.py) may write from different threads.
# Holding this lock keeps every line whole and every batch together.
WRITE_LOCK = threading.Lock()

STAGES = {"reconnaissance", "delivery", "exploitation", "installation", "command_control"}
SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
CONFIDENCES = {"low", "medium", "high"}
REQUIRED = ("agent", "stage", "timestamp", "severity", "confidence",
            "mitre_technique_id", "mitre_technique", "description",
            "evidence", "recommended_actions")

# Evidence keys the Response Orchestrator acts on, and the type each must have.
RESERVED_EVIDENCE = {
    "file_path": str,
    "process_id": int,
    "process_name": str,
    "username": str,
    "destination_ip": str,
}


class AlertError(ValueError):
    """The alert breaks the team contract and was not written."""


def log_path() -> Path:
    return Path(os.environ.get("AAKCD_ALERT_LOG", DEFAULT_LOG))


def utc_now() -> str:
    """Timestamp in the agreed format, e.g. 2026-10-14T03:00:00Z."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _is_ip(value) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def validate(alert: dict) -> dict:
    """Return a cleaned copy of the alert, or raise AlertError."""
    data = {k: v for k, v in dict(alert).items() if v is not None}

    missing = [k for k in REQUIRED if data.get(k) in (None, "", [])]
    if missing:
        raise AlertError(f"missing fields: {', '.join(missing)}")
    if data["stage"] not in STAGES:
        raise AlertError(f"stage must be one of {sorted(STAGES)}, got {data['stage']!r}")
    if data["severity"] not in SEVERITIES:
        raise AlertError(f"severity must be uppercase LOW/MEDIUM/HIGH/CRITICAL, got {data['severity']!r}")
    if data["confidence"] not in CONFIDENCES:
        raise AlertError(f"confidence must be lowercase low/medium/high, got {data['confidence']!r}")
    if not isinstance(data["evidence"], dict):
        raise AlertError("evidence must be an object {}, not a list")
    if not isinstance(data["recommended_actions"], list):
        raise AlertError("recommended_actions must be a list")
    if "source_ip" in data and not _is_ip(data["source_ip"]):
        raise AlertError(f"source_ip must be a real IP or left out, got {data['source_ip']!r}")

    evidence = {k: v for k, v in data["evidence"].items() if v is not None}
    for key, expected in RESERVED_EVIDENCE.items():
        if key in evidence and not isinstance(evidence[key], expected):
            raise AlertError(f"evidence.{key} must be {expected.__name__}, got {evidence[key]!r}")
    if "destination_ip" in evidence and not _is_ip(evidence["destination_ip"]):
        raise AlertError(f"evidence.destination_ip is not an IP: {evidence['destination_ip']!r}")
    if "file_path" in evidence and not (evidence["file_path"].startswith("/")
                                         or evidence["file_path"][1:3] in (":\\", ":/")):
        raise AlertError(f"evidence.file_path must be absolute, got {evidence['file_path']!r}")
    data["evidence"] = evidence
    return data


def emit(alert, path=None) -> dict:
    """Validate one alert and append it as one JSON line. Returns what was written."""
    if hasattr(alert, "to_dict"):
        alert = alert.to_dict()
    data = validate(alert)
    target = Path(path) if path else log_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(data, ensure_ascii=True, allow_nan=False)
    with WRITE_LOCK, target.open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")
    return data
