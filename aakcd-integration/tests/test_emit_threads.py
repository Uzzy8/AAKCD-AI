"""Two threads writing alerts at once must never mix up lines."""
import json
import threading

from shared.emit import emit

ALERT = {"agent": "recon", "stage": "reconnaissance", "timestamp": "2026-10-16T00:00:00Z",
         "severity": "HIGH", "confidence": "high", "mitre_technique_id": "T1595",
         "mitre_technique": "Active Scanning", "description": "x" * 2000,
         "evidence": {"n": 0}, "recommended_actions": ["a"]}


def test_concurrent_writes_stay_whole(tmp_path):
    log = tmp_path / "alerts.json"

    def writer(tag):
        for i in range(300):
            emit({**ALERT, "agent": tag, "evidence": {"n": i}}, log)

    threads = [threading.Thread(target=writer, args=(t,)) for t in ("recon", "c2", "delivery")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    lines = log.read_text().splitlines()
    assert len(lines) == 900
    assert all(json.loads(line)["description"] == "x" * 2000 for line in lines)
