"""Load the team's API keys and settings from one .env file.

Every agent calls load_env() before it looks for a key, so all of them read
the same file: AAKCD-Capstone/.env (see .env.example). Values already set
in the environment win, so `export GEMINI_API_KEY=...` still works.

.env is git-ignored. Never commit it, and keep it readable only by you:
    chmod 600 .env
"""
from __future__ import annotations

import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
ENV_FILE = REPO_ROOT / ".env"


def load_env(path: Path | str = ENV_FILE) -> bool:
    """Copy KEY=VALUE lines into os.environ without overriding existing
    values. Returns True if the file existed. Standard library only."""
    path = Path(path)
    if not path.is_file():
        return False
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line.startswith("export "):
            line = line[len("export "):].strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value
    return True


def gemini_key(agent: str) -> str:
    """The Gemini key for one agent: <AGENT>_GEMINI_API_KEY if set (so each
    agent can use its own free quota), otherwise the shared GEMINI_API_KEY."""
    load_env()
    return (os.environ.get(f"{agent.upper()}_GEMINI_API_KEY", "").strip()
            or os.environ.get("GEMINI_API_KEY", "").strip())


def groq_key(agent: str) -> str:
    """The Groq key for one agent: <AGENT>_GROQ_API_KEY if set (its own quota),
    otherwise the shared GROQ_API_KEY."""
    load_env()
    return (os.environ.get(f"{agent.upper()}_GROQ_API_KEY", "").strip()
            or os.environ.get("GROQ_API_KEY", "").strip())
