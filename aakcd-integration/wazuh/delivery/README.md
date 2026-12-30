# Delivery samples for Wazuh testing

`sample_alerts.jsonl` holds four safe delivery alerts (LOW, MEDIUM, HIGH,
CRITICAL) for checking the shared rules with `wazuh-logtest`. Expected
matches with `../aakcd_rules.xml`:

| Severity | Rule | Level |
|---|---:|---:|
| LOW | 100100 | 3 |
| MEDIUM | 100101 | 6 |
| HIGH | 100102 | 10 |
| CRITICAL | 100103 | 12 |

Delivery's own proposed rules (100210-100214) were retired in favour of the
team's single rule file. See `../README.md`.

`demo_files/invoice.pdf.exe` is an empty file used by `agents/delivery/demo.py`.
It is never executed.
