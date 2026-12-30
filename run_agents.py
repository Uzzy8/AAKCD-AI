"""AAKCD runner: keeps the Recon, Delivery, Exploitation, Installation and C2 agents running on the victim.

Each agent was built as its own program. This runner keeps them all in one
process and remembers what each one already reported, so a finding produces
one alert instead of one per cycle. Every alert still goes through
shared/emit.py to /var/log/aakcd/alerts.json, the file the victim's Wazuh
agent watches.

    Recon         follows Zeek's conn.log live in a background thread (port scans)
    Delivery      rescans download folders every 10 s (suspicious files)
    Exploitation  sends new lines of the command log to Gemini every 5 s (attacker commands)
    Installation  compares the host against its baseline every 60 s (persistence)
    C2            re-analyses Zeek's conn.log every 60 s (beaconing)

    sudo .venv/bin/python run_agents.py --delivery-dir /home/victim/Downloads
    sudo .venv/bin/python run_agents.py --no-recon --no-c2   # host agents only
    sudo .venv/bin/python run_agents.py --once               # one cycle, then exit (testing)

If one agent fails to start or crashes, the runner logs it and keeps the others going.
"""
from __future__ import annotations

import argparse
import importlib
import importlib.util
import json
import socket
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RECON_DIR = ROOT / "recon_agent"
sys.path.insert(0, str(ROOT / "installation_agent"))   # the installation package lives here
# Recon imports detector, zeek_parser and alerts by bare name. Appending (not inserting)
# means recon can never shadow another agent's modules; _import_recon() checks the reverse.
sys.path.append(str(RECON_DIR))

from shared.env import load_env  # noqa: E402

STATE_DIR = ROOT / ".state"
ZEEK_CONN_LOG = "/opt/zeek/logs/current/conn.log"
COMMAND_LOG = "/var/log/aakcd/commands.log"


def log(agent: str, message: str) -> None:
    print(f"{datetime.now():%H:%M:%S} [{agent}] {message}", flush=True)


class DeliveryLoop:
    """Rescans folders; alerts once per file version (path + size + modified time)."""

    def __init__(self, folders, state_file=STATE_DIR / "delivery_seen.json", ai_enabled=None):
        from agents.delivery.delivery_agent import DeliveryAgent
        self.agent = DeliveryAgent(ai_enabled=ai_enabled)
        self.folders = [Path(f) for f in folders]
        self.state_file = Path(state_file)
        try:
            self.seen = set(json.loads(self.state_file.read_text()))
        except (FileNotFoundError, ValueError):
            self.seen = set()

    @staticmethod
    def fingerprint(path: Path) -> str:
        info = path.stat()
        return f"{path.resolve()}|{info.st_size}|{int(info.st_mtime)}"

    def run(self) -> list[dict]:
        from agents.delivery.jsonl_output import append_alerts
        from shared.emit import log_path
        written = []
        for folder in self.folders:
            if not folder.is_dir():
                log("delivery", f"folder not found: {folder}")
                continue
            for path in sorted(p for p in folder.iterdir() if p.is_file()):
                try:
                    key = self.fingerprint(path)
                except FileNotFoundError:
                    continue  # removed (e.g. quarantined) while scanning
                if key in self.seen:
                    continue
                alerts = self.agent.analyse_file(path)
                if alerts:
                    append_alerts(alerts, log_path())
                    written.extend(a.to_dict() for a in alerts)
                    log("delivery", f"{len(alerts)} alert(s) for {path.name}")
                self.seen.add(key)
        self._save()
        return written

    def _save(self):
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        self.state_file.write_text(json.dumps(sorted(self.seen)))


class InstallationLoop:
    """Runs the installation scan; the agent itself alerts once per new entry."""

    def __init__(self, host: str, use_ai: bool = True):
        from installation_agent.agent import run_once
        from installation_agent.baseline import baseline_path
        self.host, self.use_ai, self._run_once = host, use_ai, run_once
        self.ready = baseline_path(host).exists()
        if not self.ready:
            log("installation", f"no baseline for '{host}'. On a clean system run: "
                                f"cd installation_agent && sudo ../.venv/bin/python main.py baseline --host {host}")

    def run(self) -> list[dict]:
        if not self.ready:
            return []
        # The installation agent prints a few lines every scan; swallow that
        # chatter so a real alert is not lost in it. The runner still logs below
        # when the scan actually finds something.
        import contextlib, io
        with contextlib.redirect_stdout(io.StringIO()):
            alerts = self._run_once(self.host, use_ai=self.use_ai)
        if alerts:
            log("installation", f"{len(alerts)} alert(s)")
        return alerts


def _import_recon() -> dict:
    """Import recon's bare-name modules and confirm they really came from recon_agent/."""
    modules = {}
    for name in ("zeek_parser", "detector", "alerts"):
        module = importlib.import_module(name)
        if Path(module.__file__).resolve().parent != RECON_DIR:
            raise ImportError(f"'{name}' loaded from {module.__file__}, not recon_agent/: "
                              f"another folder on sys.path has a module with the same name")
        modules[name] = module
    return modules


class ReconThread:
    """Follows Zeek's conn.log in a background thread and alerts on port scans.

    Like recon_agent/run_agent.py --follow, it reads only lines Zeek writes after
    startup, so a restarted runner does not re-alert old scans. The detector (and
    its cooldown memory) lives as long as the runner, even if the follower restarts.
    """

    def __init__(self, conn_log=ZEEK_CONN_LOG, cooldown: float = 300.0, allowlist=(),
                 use_ai: bool = False, poll_seconds: float = 1.0, retry_seconds: float = 30.0):
        recon = _import_recon()
        self._follower = recon["zeek_parser"].LogFollower
        self._build_alert = recon["alerts"].build_alert
        self._write_alert = recon["alerts"].write_alert
        self._enrich = None
        if use_ai:
            from enrich import enrich_alert
            self._enrich = enrich_alert
        detector = recon["detector"]
        self.detector = detector.ScanDetector(
            detector.DetectorConfig(cooldown_seconds=cooldown, allowlist=tuple(allowlist)),
            on_suppressed=self._suppressed,
        )
        self.conn_log = str(conn_log)
        self.cooldown = cooldown
        self.poll_seconds, self.retry_seconds = poll_seconds, retry_seconds
        self.alerts_written = 0
        self.following = threading.Event()   # set once the log is open and being watched
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="recon", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout)

    def is_alive(self) -> bool:
        return self._thread.is_alive()

    def _run(self) -> None:
        while not self._stop.is_set():
            follower = None
            try:
                if not Path(self.conn_log).exists():
                    log("recon", f"waiting for {self.conn_log} (is Zeek running?)")
                follower = self._follower(self.conn_log)
                pass   # ready; the runner prints one consolidated "watching" line instead
                self.following.set()
                while not self._stop.is_set():
                    events = follower.poll()
                    for event in events:
                        self._handle(event)
                    if not events:
                        self._stop.wait(self.poll_seconds)
            except Exception as error:  # restart the follower; the other agents never notice
                log("recon", f"error: {type(error).__name__}: {error}. Retrying in {self.retry_seconds:.0f}s")
                self._stop.wait(self.retry_seconds)
            finally:
                if follower is not None:
                    follower.close()

    def _handle(self, event) -> None:
        finding = self.detector.process(event)
        if not finding:
            return
        alert = self._build_alert(finding)
        if self._enrich:
            try:
                alert = self._enrich(alert)
            except Exception as error:
                log("recon", f"AI enrichment failed, sending rule-based alert: {type(error).__name__}: {error}")
        try:
            self._write_alert(alert)
        except Exception as error:
            log("recon", f"could not write alert for {finding.src_ip}: {type(error).__name__}: {error}")
            return
        self.alerts_written += 1
        log("recon", f"{finding.severity} {finding.scan_type} scan from {finding.src_ip} "
                     f"({finding.distinct_targets} targets)")

    @staticmethod
    def _suppressed(s) -> None:
        log("recon", f"suppressed: {s.src_ip} still scanning ({s.distinct_targets} targets, "
                     f"would be {s.severity}), last alert {s.seconds_since_alert:.0f}s ago")


class C2Loop:
    """Re-analyses Zeek's conn.log; alerts once per (internal host, destination IP, port)."""

    def __init__(self, conn_log=ZEEK_CONN_LOG, state_file=STATE_DIR / "c2_seen.json", use_ai: bool = False):
        from agents.command_control.c2_agent import analyse, emit_alerts, local_addresses
        from agents.command_control.parsers import load_events
        self._analyse, self._emit, self._load = analyse, emit_alerts, load_events
        # Only this machine's own traffic counts; Zeek may also see other hosts.
        self.monitored_hosts = local_addresses()
        self.conn_log = Path(conn_log)
        self.state_file = Path(state_file)
        self.use_ai = use_ai
        self._reported_missing = False
        try:
            self.seen = set(json.loads(self.state_file.read_text()))
        except (FileNotFoundError, ValueError):
            self.seen = set()

    @staticmethod
    def key(alert: dict) -> str:
        evidence = alert["evidence"]
        return f"{evidence['internal_host']}|{evidence['destination_ip']}|{evidence['destination_port']}"

    def run(self) -> list[dict]:
        if not self.conn_log.exists():
            if not self._reported_missing:
                log("c2", f"{self.conn_log} not found (is Zeek running?); will keep checking")
                self._reported_missing = True
            return []
        self._reported_missing = False

        # Analyse without AI, then enrich only the new beacons, so the AI isn't
        # asked about the same beacon every minute.
        events = self._load(str(self.conn_log))
        new = [a for a in self._analyse(events, monitored_hosts=self.monitored_hosts)
               if self.key(a) not in self.seen]
        if not new:
            return []
        if self.use_ai:
            try:
                from agents.command_control.enrichment import enrich_all
                enrich_all(new, None)
            except Exception as error:
                log("c2", f"AI enrichment failed, sending rule-based alerts: {type(error).__name__}: {error}")

        written = []
        try:
            for alert in new:
                self._emit([alert])
                self.seen.add(self.key(alert))
                written.append(alert)
                log("c2", f"{alert['severity']} beacon {self.key(alert).replace('|', ' -> ', 1)}")
        finally:
            self._save()  # keep what was sent even if a later alert fails
        return written

    def _save(self):
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        self.state_file.write_text(json.dumps(sorted(self.seen)))


class ExploitationLoop:
    """Sends commands appended to a log to the exploitation agent, each line once.

    The byte offset (and the file's inode, to spot rotation) lives in .state/, so a
    restarted runner carries on from where it stopped. On the very first start it
    skips what is already in the log, like Recon, instead of sending the history to Gemini.
    """

    def __init__(self, command_log=COMMAND_LOG, state_file=None, max_lines: int = 5):
        self.agent = importlib.import_module("agents.exploitation.agent")
        self.command_log = Path(command_log)
        self.state_file = Path(state_file) if state_file else STATE_DIR / "exploitation_offset.json"
        # Each command can take up to ~25 s when Gemini is busy (the agent retries),
        # so a burst is spread over several cycles instead of stalling the other agents.
        self.max_lines = max_lines
        self._noted: set[str] = set()
        try:
            state = json.loads(self.state_file.read_text())
            self.inode, self.offset = state["inode"], state["offset"]
        except (FileNotFoundError, ValueError, KeyError, TypeError):
            self.inode, self.offset = None, 0
            if self.command_log.exists():
                info = self.command_log.stat()
                self.inode, self.offset = info.st_ino, info.st_size
                self._save()
                pass   # first start: skip the backlog quietly

    def _note_once(self, problem: str, message: str) -> None:
        if problem not in self._noted:
            self._noted.add(problem)
            log("exploitation", message)

    def _has_key(self) -> bool:
        import shared.env
        try:
            return bool(shared.env.groq_key("exploitation"))
        except Exception:
            return False

    def run(self) -> list[dict]:
        if not self._has_key():
            self._note_once("key", "no Gemini key (EXPLOITATION_GEMINI_API_KEY or GEMINI_API_KEY); "
                                   "new commands wait in the log until one is added to .env")
            return []
        self._noted.discard("key")
        try:
            info = self.command_log.stat()
        except FileNotFoundError:
            self._note_once("file", f"{self.command_log} not found; will keep checking")
            return []
        self._noted.discard("file")
        if info.st_ino != self.inode or info.st_size < self.offset:   # rotated or truncated
            self.inode, self.offset = info.st_ino, 0
            self._save()
        if info.st_size == self.offset:
            return []

        written = []
        with self.command_log.open("rb") as handle:
            handle.seek(self.offset)
            for _ in range(self.max_lines):
                line = handle.readline()
                if not line.endswith(b"\n"):
                    break   # nothing left, or the writer hasn't finished the line yet
                command = line.decode("utf-8", errors="replace").strip()
                if command:
                    alert = self._analyse(command)
                    if alert:
                        written.append(alert)
                self.offset += len(line)
                self._save()   # after every line, so a crash never re-sends one to Gemini
        return written

    def _analyse(self, command: str):
        """Feed one command through the agent unchanged: Gemini verdict, alert, shared log."""
        from shared.emit import AlertError, emit
        try:
            alert = self.agent.parse_to_json(self.agent.analyse_command(command), command)
            if alert is None:
                return None   # benign, or Gemini gave no usable verdict
            written = emit(alert)
        except AlertError as error:
            log("exploitation", f"alert rejected: {error}")
            return None
        except Exception as error:   # skip this command; the rest of the log still gets analysed
            log("exploitation", f"error on '{command[:60]}': {type(error).__name__}: {error}")
            return None
        log("exploitation", f"{written['severity']} {written['mitre_technique_id']}: {command[:60]}")
        return written

    def _save(self):
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        self.state_file.write_text(json.dumps({"inode": self.inode, "offset": self.offset}))


def _start(name: str, build):
    """Build one agent; if it can't start, log why and let the others run."""
    try:
        return build()
    except Exception as error:
        log(name, f"not running: failed to start: {type(error).__name__}: {error}")
        return None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Run the AAKCD agents continuously in one process")
    parser.add_argument("--delivery-dir", action="append", default=[],
                        help="Folder to watch for delivered files (repeatable)")
    parser.add_argument("--delivery-every", type=float, default=10, help="Seconds between delivery scans")
    parser.add_argument("--installation-every", type=float, default=60, help="Seconds between installation scans")
    parser.add_argument("--exploitation-every", type=float, default=5,
                        help="Seconds between checks of the command log")
    parser.add_argument("--c2-every", type=float, default=60, help="Seconds between C2 analyses of conn.log")
    parser.add_argument("--host", default=socket.gethostname(), help="Name of this host's installation baseline")
    parser.add_argument("--conn-log", default=ZEEK_CONN_LOG, help="Zeek conn.log read by Recon and C2")
    parser.add_argument("--command-log", default=COMMAND_LOG,
                        help="Command log the Exploitation agent reads, one command per line")
    parser.add_argument("--recon-cooldown", type=float, default=300.0,
                        help="Seconds before the same source can alert again at the same severity "
                             "(default 300; use e.g. 30 for demos)")
    parser.add_argument("--recon-allow", action="append", default=[],
                        help="CIDR of an authorised scanner that Recon ignores (repeatable)")
    parser.add_argument("--no-ai", action="store_true", help="Skip AI enrichment for Delivery and Installation")
    parser.add_argument("--recon-ai", action="store_true", help="Add the CrewAI/Gemini explanation to Recon alerts")
    parser.add_argument("--c2-ai", action="store_true", help="Add AI enrichment to new C2 alerts")
    for agent in ("recon", "delivery", "exploitation", "installation", "c2"):
        parser.add_argument(f"--no-{agent}", action="store_true", help=f"Don't run the {agent} agent")
    parser.add_argument("--status-every", type=float, default=15,
                        help="Seconds between runner heartbeat lines (0 to turn them off)")
    parser.add_argument("--once", action="store_true", help="Run one cycle of each agent, then exit")
    args = parser.parse_args(argv)

    load_env()
    from shared.emit import log_path

    loops = []

    def add(name, every, build):
        loop = _start(name, build)
        if loop is not None:
            loops.append([name, loop, every, 0.0])

    recon = None
    if args.no_recon:
        log("recon", "turned off (--no-recon)")
    else:
        recon = _start("recon", lambda: ReconThread(args.conn_log, cooldown=args.recon_cooldown,
                                                    allowlist=args.recon_allow, use_ai=args.recon_ai))
    if args.no_delivery:
        log("delivery", "turned off (--no-delivery)")
    elif not args.delivery_dir:
        log("delivery", "not running: give a folder with --delivery-dir")
    else:
        add("delivery", args.delivery_every,
            lambda: DeliveryLoop(args.delivery_dir, ai_enabled=False if args.no_ai else None))
    if args.no_exploitation:
        log("exploitation", "turned off (--no-exploitation)")
    else:
        add("exploitation", args.exploitation_every, lambda: ExploitationLoop(args.command_log))
    if args.no_installation:
        log("installation", "turned off (--no-installation)")
    else:
        add("installation", args.installation_every,
            lambda: InstallationLoop(args.host, use_ai=not args.no_ai))
    if args.no_c2:
        log("c2", "turned off (--no-c2)")
    else:
        add("c2", args.c2_every, lambda: C2Loop(args.conn_log, use_ai=args.c2_ai))

    if recon is None and not loops:
        log("runner", "no agents running, nothing to do")
        return 1

    active = (["recon"] if recon is not None else []) + [name for name, *_ in loops]
    log("runner", f"online \u2014 watching: {', '.join(active)}")
    log("runner", f"alerts go to {log_path()}. Press Ctrl+C to stop.")
    if recon is not None:
        recon.start()
    try:
        alerts_since = 0
        next_status = time.monotonic() + args.status_every
        while True:
            now = time.monotonic()
            for entry in loops:
                name, loop, every, due = entry
                if now < due:
                    continue
                try:
                    result = loop.run()
                    alerts_since += len(result or [])
                except Exception as error:  # one agent failing must not stop the others
                    log(name, f"error: {type(error).__name__}: {error}")
                entry[3] = now + every
            if args.once:
                return 0
            if args.status_every and now >= next_status:
                if alerts_since:
                    log("runner", f"{alerts_since} new alert(s) this cycle (see above)")
                else:
                    log("runner", "no new alerts")
                alerts_since = 0
                next_status = now + args.status_every
            time.sleep(1)
    except KeyboardInterrupt:
        log("runner", "stopped")
        return 0
    finally:
        if recon is not None:
            recon.stop()


if __name__ == "__main__":
    sys.exit(main())
