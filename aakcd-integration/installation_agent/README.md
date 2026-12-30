# Installation Agent (AAKCD)

Detects the Installation stage of the Cyber Kill Chain: an attacker setting
up persistence so they survive a reboot or a lost session (MITRE TA0003).

## How it works

1. `baseline` saves a snapshot of every persistence location on a known-good machine.
2. `scan` takes a new snapshot and reports each entry that is not in the baseline.
3. Each new entry gets a severity and confidence from fixed rules (`rules.py`),
   then goes to the shared AAKCD alert file through `shared/emit.py`.
   Each entry alerts once; the agent remembers what it already reported.
4. If `GROQ_API_KEY` is set, Groq (`openai/gpt-oss-20b`, override with
   `GROQ_MODEL`) adds `ai_summary` and `ai_recommended_actions` to each alert,
   and prints a short briefing for the whole scan (`installation_agent/ai.py`).
   The AI never changes severity, confidence or evidence. If Groq is
   unreachable, alerts still go out with `ai_status: unavailable`.

## What it watches

| Platform | Technique | Where |
|---|---|---|
| Linux | T1136.001 Local account | `/etc/passwd` (UID 0 and UID 1000+) |
| Linux | T1053.003 Cron | `/etc/crontab`, `/etc/cron.d/`, user crontabs |
| Linux | T1543.002 Systemd service | `/etc/systemd/system/*.service` |
| Linux | T1098.004 SSH authorized keys | `~/.ssh/authorized_keys` for root and users |
| Windows | T1547.001 Run keys | HKCU and HKLM `...\CurrentVersion\Run` |
| Windows | T1053.005 Scheduled task | `schtasks` |
| Windows | T1543.003 Service | `Win32_Service` |

The agent picks the collector for the operating system it runs on.

## Evidence for the Response Orchestrator

| Alert | Evidence key | Response |
|---|---|---|
| New account | `username` | `disable-account` |
| New cron job, service, Run key or task | `file_path`: the payload it runs, e.g. `/tmp/.x/beacon.sh` | `quarantine-file` |
| New SSH key | none | Alert only. Quarantining `authorized_keys` would lock out legitimate keys too |

`file_path` is left out when the only paths are system folders
(`/usr`, `/etc`, `C:\Windows` and so on), which the orchestrator refuses to touch.

## Running it (on the victim, as root)

```bash
cd installation_agent
sudo python3 main.py baseline            # once, on a clean system
sudo python3 main.py scan                # report anything new (with AI if GROQ_API_KEY is set)
sudo python3 main.py scan --no-ai        # rules only
```

Alerts go to `/var/log/aakcd/alerts.json`. Set `AAKCD_ALERT_LOG` to test without root.

## Groq key

Copy `.env.example` to `.env` in this folder and put your key in
`GROQ_API_KEY`. `.env` is git-ignored: never commit it.

## Tests

```bash
python3 -m pytest tests/test_installation_agent.py
```

## Known limitations

- Baseline comparison: anything added before the baseline is invisible.
- Shell start-up files (`~/.bashrc`, `/etc/profile.d`) are not watched yet.
- Ratings are heuristics, not calibrated against normal admin activity.
