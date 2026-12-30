import argparse
import socket
import sys
from pathlib import Path

# Make the repository's shared/ package importable when run from this folder.
sys.path.append(str(Path(__file__).resolve().parents[1]))

from installation_agent.agent import run_once
from installation_agent.baseline import capture_baseline, baseline_path


def main():
    parser = argparse.ArgumentParser(
        description="Installation/Persistence Detection Agent (Linux and Windows)"
    )

    parser.add_argument(
        "command",
        choices=["baseline", "scan"],
        help="Create a baseline or run a detection scan.",
    )

    parser.add_argument(
        "--host",
        default=socket.gethostname(),
        help="Logical hostname used for the baseline filename.",
    )

    parser.add_argument(
        "--no-ai",
        action="store_true",
        help="Skip Groq enrichment even if GROQ_API_KEY is set.",
    )

    args = parser.parse_args()

    if args.command == "baseline":
        print(f"[+] Creating baseline for {args.host}...")
        snapshot = capture_baseline(args.host)

        print(f"[+] Baseline saved to: {baseline_path(args.host)}")

        for technique_id, entries in snapshot["techniques"].items():
            print(f"    {technique_id}: {len(entries)} entries")

        return 0

    if args.command == "scan":
        try:
            alerts = run_once(args.host, use_ai=not args.no_ai)
        except FileNotFoundError as error:
            print(f"[!] {error}")
            return 1

        if not alerts:
            print("[+] No new persistence entries detected.")

        return 0


if __name__ == "__main__":
    sys.exit(main())
