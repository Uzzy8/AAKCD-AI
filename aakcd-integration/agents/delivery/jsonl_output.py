"""Append Delivery alerts as individual JSON records for log collection."""
import json
from pathlib import Path

from shared.emit import WRITE_LOCK, log_path, validate

# The shared file the victim's Wazuh agent watches (/var/log/aakcd/alerts.json,
# or AAKCD_ALERT_LOG if set). Every AAKCD agent writes to the same file.
DEFAULT_LOG = log_path()


def append_alerts(alerts, output_path=DEFAULT_LOG):
    path = Path(output_path).expanduser().resolve()
    # Validate and serialise everything before opening, so an invalid record
    # cannot leave a partial batch in the log.
    lines = [json.dumps(validate(alert.to_dict()), ensure_ascii=True, allow_nan=False)
             for alert in alerts]
    path.parent.mkdir(parents=True, exist_ok=True)
    with WRITE_LOCK, path.open('a', encoding='utf-8') as stream:
        for line in lines:
            stream.write(line + '\n')
    return path
