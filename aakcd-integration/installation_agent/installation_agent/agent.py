import json

from .ai import enrich_alert, enrich_scan, groq_configured
from .alert import build_alert, send_alert
from .baseline import BASELINE_DIR, baseline_path, load_baseline
from .collectors import collect_all, platform_name
from .diff import create_entry_key, find_new_entries
from .rules import classify


def _reported_path(host: str):
    return baseline_path(host).with_suffix(".reported.json")


def _load_reported(host: str) -> set:
    try:
        return set(json.loads(_reported_path(host).read_text()))
    except (FileNotFoundError, ValueError):
        return set()


def _save_reported(host: str, keys: set) -> None:
    BASELINE_DIR.mkdir(parents=True, exist_ok=True)
    _reported_path(host).write_text(json.dumps(sorted(keys)))


def run_once(host: str, use_ai: bool = True) -> list[dict]:
    """Compare the system with its baseline and alert once per new entry.
    Groq explains each alert when GROQ_API_KEY is set, unless use_ai is False."""
    print(f"[+] Running installation agent against {host} ({platform_name()})")
    baseline = load_baseline(host)
    current = {"host": host, "platform": platform_name(), "techniques": collect_all()}
    changes = find_new_entries(baseline, current)
    reported = _load_reported(host)
    fresh = [c for c in changes
             if f"{c['technique_id']}|{create_entry_key(c['entry'])}" not in reported]
    print(f"[+] Found {len(changes)} new persistence entries ({len(fresh)} not yet reported)")

    ai_enabled = use_ai and groq_configured()
    if use_ai and not ai_enabled:
        print("[!] GROQ_API_KEY not set; skipping AI enrichment. Copy .env.example to .env.")
    elif ai_enabled:
        print("[+] Groq AI enrichment enabled")

    alerts = []
    for change in fresh:
        technique_id, entry = change["technique_id"], change["entry"]
        severity, confidence = classify(entry, technique_id)
        alert = build_alert(host, technique_id, entry, severity, confidence)
        if ai_enabled:
            enrich_alert(alert)
        alerts.append(send_alert(alert))
        reported.add(f"{technique_id}|{create_entry_key(entry)}")
    _save_reported(host, reported)

    if ai_enabled and alerts:
        briefing = enrich_scan(alerts)
        if briefing:
            print("\n[AI scan briefing]")
            print(briefing)
    return alerts
