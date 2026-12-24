"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from .config import Settings
from .detections import DETECTIONS
from .inventory import Inventory
from .llm import Analyst, LLMError, OllamaClient
from .pipeline import log, run
from .report import console_summary, to_json, write_reports
from .splunk import RecordingClient, ReplayClient, SplunkClient, SplunkError

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="triage_agent",
        description="Correlated, guard-railed AI triage for Splunk detections.",
    )
    src = p.add_mutually_exclusive_group()
    src.add_argument("--replay", metavar="DIR", help="read recorded Splunk results instead of querying Splunk")
    src.add_argument("--record", metavar="DIR", help="query Splunk live and save every result to DIR")
    p.add_argument("--no-llm", action="store_true", help="rule engine only, no model calls")
    p.add_argument("--votes", type=int, help="AI runs per case; >1 enables self-consistency voting")
    p.add_argument("--model", help="Ollama model (default llama3.2:3b or $OLLAMA_MODEL)")
    p.add_argument("--lookback", help="detection window, Splunk syntax (default -60m)")
    p.add_argument("--only", nargs="+", choices=[d.id for d in DETECTIONS], help="run only these detections")
    p.add_argument("--inventory", default=os.path.join(HERE, "inventory.json"), help="asset/identity inventory JSON")
    p.add_argument("--out", default=None, help="report directory (default ./reports)")
    p.add_argument("--json", action="store_true", help="print all case JSON to stdout")
    p.add_argument("--check", action="store_true", help="test Splunk and Ollama connectivity, then exit")
    p.add_argument("--list", action="store_true", help="list detections and exit")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    s = Settings.from_env()
    if args.votes:
        s.votes = max(1, args.votes)
    if args.model:
        s.model = args.model
    if args.lookback:
        s.lookback = args.lookback
    out_dir = args.out or s.report_dir

    if args.list:
        for d in DETECTIONS:
            print(f"{d.id:18} {d.technique.id:10} stage {d.stage}  base {d.base_risk:3}  {d.name}")
            if d.note:
                print(f"{'':18} {d.note}")
        return 0

    try:
        inv = Inventory.load(args.inventory)
    except (OSError, ValueError) as e:
        log(f"[!] Could not load inventory {args.inventory}: {e}")
        return 1

    try:
        if args.replay:
            client = ReplayClient(args.replay)
        elif args.record:
            client = RecordingClient(SplunkClient(s), args.record)
        else:
            client = SplunkClient(s)
    except SplunkError as e:
        log(f"[!] {e}")
        return 1

    analyst = None
    if not args.no_llm:
        ollama = OllamaClient(s)
        try:
            log(f"[+] {ollama.check()}")
            analyst = Analyst(ollama, s)
        except LLMError as e:
            log(f"[!] {e}")
            log("[!] Continuing with the rule engine only. Every case will be flagged for human review.")

    if args.check:
        try:
            log(f"[+] {client.check()}")
        except SplunkError as e:
            log(f"[!] {e}")
            return 1
        return 0 if analyst or args.no_llm else 1

    try:
        results = run(client, s, inv, analyst, args.only)
    except SplunkError as e:
        log(f"[!] {e}")
        return 1

    print(console_summary(results))
    if results:
        paths = write_reports(results, s, out_dir)
        print(f"\nReports written to {out_dir}/ ({len(paths)} files)")
    if args.json:
        print(json.dumps([to_json(r) for r in results], indent=2))
    return 0
