import json

from shared.alert_schema import Alert
from shared.emit import emit, utc_now

from .paths import payload_path

TECHNIQUES = {
    # Windows (original)
    "T1547.001": ("Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder", "TA0003", "Persistence"),
    "T1053.005": ("Scheduled Task/Job: Scheduled Task", "TA0003", "Persistence"),
    "T1543.003": ("Create or Modify System Process: Windows Service", "TA0003", "Persistence"),
    # Linux
    "T1136.001": ("Create Account: Local Account", "TA0003", "Persistence"),
    "T1053.003": ("Scheduled Task/Job: Cron", "TA0003", "Persistence"),
    "T1543.002": ("Create or Modify System Process: Systemd Service", "TA0003", "Persistence"),
    "T1098.004": ("Account Manipulation: SSH Authorized Keys", "TA0003", "Persistence"),
}

DESCRIPTIONS = {
    "T1136.001": "A new local account '{name}' (UID {uid}) appeared on {host} that was not in the saved baseline.",
    "T1053.003": "A new cron job appeared on {host} in {source}: {command}",
    "T1543.002": "A new systemd service '{name}' appeared on {host}, running: {command}",
    "T1098.004": "A new SSH key now grants login to '{user}' on {host} ({source}).",
}

ACTIONS = {
    "T1136.001": ["Confirm whether this account was created through change control.",
                  "If not, disable the account and review how it was created."],
    "T1098.004": ["Confirm who added this key and whether the user expects it.",
                  "If unexpected, remove the key and review recent logins for this user."],
}
DEFAULT_ACTIONS = ["Validate whether this persistence change was authorised.",
                   "Inspect the referenced executable and related host events.",
                   "If confirmed malicious, follow the incident response procedure."]


def build_evidence(host: str, technique_id: str, entry: dict) -> dict:
    """Keep cross-agent evidence keys exact (see INTEGRATION.md)."""
    evidence = {"host": host, "baseline_comparison": "new_entry", "entry": entry}
    if technique_id == "T1136.001":
        # A new account is the one case where disabling it is the response.
        evidence["username"] = entry["name"]
        return evidence
    if technique_id == "T1098.004":
        # Quarantining authorized_keys would also lock out legitimate keys,
        # so this alert carries no automatic-response evidence.
        return evidence
    # Cron, systemd, Run keys, scheduled tasks and services: point at the payload
    # they run, not the whole command line or a protected system file.
    path = payload_path(entry.get("command") or entry.get("path"))
    if path:
        evidence["file_path"] = path
    return evidence


def build_alert(host: str, technique_id: str, entry: dict, severity: str, confidence: str) -> dict:
    name, tactic_id, tactic = TECHNIQUES.get(technique_id, ("Unknown technique", None, None))
    template = DESCRIPTIONS.get(technique_id)
    try:
        description = template.format(host=host, **entry) if template else None
    except (KeyError, IndexError):
        description = None
    alert = Alert(
        agent="installation",
        stage="installation",
        timestamp=utc_now(),
        severity=severity,
        confidence=confidence,
        mitre_tactic_id=tactic_id,
        mitre_tactic=tactic,
        mitre_technique_id=technique_id,
        mitre_technique=name,
        source_ip=None,
        description=description or f"A persistence entry not present in the saved baseline was detected on host {host}.",
        evidence=build_evidence(host, technique_id, entry),
        recommended_actions=list(ACTIONS.get(technique_id, DEFAULT_ACTIONS)),
    )
    return alert.to_dict()


def send_alert(alert: dict) -> dict:
    """Validate and append to the shared AAKCD alert file, then print it."""
    written = emit(alert)
    print(json.dumps(written, indent=2))
    return written
