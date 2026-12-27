"""Runtime settings. Secrets come from the environment, never from code."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional


def load_env_file(path: str) -> None:
    """Read KEY=VALUE lines from a local, gitignored file (lab.env).

    Real environment variables win, so a one-off export still overrides the file.
    """
    if not os.path.isfile(path):
        return
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            if key.startswith("export "):
                key = key[len("export "):].strip()
            value = value.strip().strip("'").strip('"')
            if key and key not in os.environ:
                os.environ[key] = value


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


@dataclass
class Settings:
    # Splunk
    splunk_url: str = "https://127.0.0.1:8089"
    splunk_user: str = "admin"
    splunk_pass: Optional[str] = None
    splunk_ca_bundle: Optional[str] = None   # path to CA cert; unset = lab self-signed (unverified)
    index: str = "windows"
    dc_host: str = "DC01"

    # Time windows (Splunk relative time syntax)
    lookback: str = "-60m"          # where detections look
    context_window: str = "-24h"    # where enrichment pivots look
    baseline_window: str = "-7d"    # history used to decide "is this new?"

    # Local LLM (Ollama)
    ollama_url: str = "http://localhost:11434"
    model: str = "llama3.2:3b"
    votes: int = 1                  # >1 = self-consistency voting
    max_retries: int = 2            # re-asks after a failed validation
    temperature: float = 0.0
    seed: int = 42
    num_ctx: int = 8192

    # Behaviour
    http_timeout: int = 120
    min_confidence: float = 0.6     # below this, a human reviews the verdict
    max_list: int = 20              # cap on any list shown to the model
    report_dir: str = "reports"

    @classmethod
    def from_env(cls, env_file: Optional[str] = None) -> "Settings":
        if env_file:
            load_env_file(env_file)
        s = cls()
        s.splunk_url = os.getenv("SPLUNK_URL", s.splunk_url).rstrip("/")
        s.splunk_user = os.getenv("SPLUNK_USER", s.splunk_user)
        s.splunk_pass = os.getenv("SPLUNK_PASS")
        s.splunk_ca_bundle = os.getenv("SPLUNK_CA_BUNDLE") or None
        s.index = os.getenv("SPLUNK_INDEX", s.index)
        s.dc_host = os.getenv("DC_HOST", s.dc_host)
        ollama = os.getenv("OLLAMA_URL", s.ollama_url).rstrip("/")
        # v1 used the full /api/generate URL; accept either form
        for suffix in ("/api/generate", "/api/chat"):
            if ollama.endswith(suffix):
                ollama = ollama[: -len(suffix)]
        s.ollama_url = ollama
        s.model = os.getenv("OLLAMA_MODEL", s.model)
        s.http_timeout = _env_int("HTTP_TIMEOUT", s.http_timeout)
        s.votes = max(1, _env_int("TRIAGE_VOTES", s.votes))
        return s
