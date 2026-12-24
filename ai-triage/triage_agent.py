#!/usr/bin/env python3
"""triage_agent.py - run the v2 triage agent.

    python3 triage_agent.py --check                          # test Splunk + Ollama
    python3 triage_agent.py                                   # live run
    python3 triage_agent.py --votes 3                         # self-consistency voting
    python3 triage_agent.py --replay fixtures/lab-replay      # offline, recorded data
    python3 triage_agent.py --record fixtures/my-run          # live run, saved for replay
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from socagent.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
