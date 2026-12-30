# Wazuh integration

Every AAKCD agent writes its alerts to one file on the victim,
`/var/log/aakcd/alerts.json`, one JSON alert per line (see `shared/emit.py`).
The victim's Wazuh agent ships each line to the manager, where one shared
rule file turns it into an alert.

| File | Install where | What it does |
|---|---|---|
| `aakcd_rules.xml` | Manager: custom rules `local_rules.xml` | Rules 100100-100103: LOW 3, MEDIUM 6, HIGH 10, CRITICAL 12 |
| `victim_localfile.xml` | Each victim: inside `<ossec_config>` in `/var/ossec/etc/ossec.conf` | Tells the Wazuh agent to watch the shared alert file |
| `delivery/sample_alerts.jsonl` | Nowhere (test data) | Four delivery alerts, LOW to CRITICAL, for `wazuh-logtest` |

Agents must not ship their own rule files. One generic rule set covers all
five stages, and Wazuh rejects duplicate rule IDs.

## Check it works

1. On the manager: `/var/ossec/bin/wazuh-logtest`, paste a line from
   `delivery/sample_alerts.jsonl`, and confirm rule 100100-100103 matches.
2. Restart the manager after any rule change:
   `docker restart single-node-wazuh.manager-1` in the lab.
3. Run any agent on the victim, then search `rule.groups:aakcd` in the
   dashboard's Threat Hunting view.
