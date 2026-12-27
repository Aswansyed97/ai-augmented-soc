"""Command line entry point."""

from __future__ import annotations

import argparse
import contextlib
import getpass
import io
import json
import os
import sys
import time
from datetime import datetime
from typing import List, Optional

from .config import Settings
from .detections import DETECTIONS
from .inventory import Inventory
from .llm import Analyst, LLMError, OllamaClient
from .pipeline import log, run
from .readiness import check_lab
from .report import console_summary, to_json, write_reports
from .splunk import RecordingClient, ReplayClient, SplunkClient, SplunkError

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOCAL_INVENTORY = os.path.join(HERE, "inventory.local.json")   # real lab IPs, gitignored
DEFAULT_INVENTORY = os.path.join(HERE, "inventory.json")       # placeholder IPs, committed
LAB_ENV = os.path.join(HERE, "lab.env")                         # SPLUNK_URL etc., gitignored


def default_inventory() -> str:
    return LOCAL_INVENTORY if os.path.isfile(LOCAL_INVENTORY) else DEFAULT_INVENTORY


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
    p.add_argument("--inventory", default=None,
                   help="asset/identity inventory JSON (default: inventory.local.json if present, else inventory.json)")
    p.add_argument("--out", default=None, help="report directory (default ./reports)")
    p.add_argument("--json", action="store_true", help="print all case JSON to stdout")
    p.add_argument("--check", action="store_true", help="check Splunk, DC01 logging, lab hosts and Ollama, then exit")
    p.add_argument("--list", action="store_true", help="list detections and exit")
    p.add_argument("--watch", nargs="?", type=int, const=30, metavar="SECONDS",
                   help="keep watching Splunk and report new attacks as they land (default every 30s)")
    return p


def watch(client, s, inv, analyst, only, out_dir, interval, cycles: Optional[int] = None) -> int:
    """Poll Splunk and print each new or growing attack once. Ctrl+C stops."""
    seen: set = set()
    done = 0
    print(f"Watching {s.dc_host} through Splunk every {interval}s. Attack from Kali; Ctrl+C to stop.", flush=True)
    try:
        while cycles is None or done < cycles:
            now = datetime.now()
            try:
                with contextlib.redirect_stderr(io.StringIO()):
                    results = run(client, s, inv, analyst, only,
                                  run_tag=now.strftime("%Y%m%d-%H%M%S"), seen=seen)
            except SplunkError as e:
                print(f"{now:%H:%M:%S}  NOT WATCHING: {e}", flush=True)
            else:
                if results:
                    print(f"{now:%H:%M:%S}  New activity:{console_summary(results)}", flush=True)
                    write_reports(results, s, out_dir)
                    print(f"Reports written to {out_dir}/", flush=True)
                else:
                    print(f"{now:%H:%M:%S}  nothing new", flush=True)
            done += 1
            if cycles is None or done < cycles:
                time.sleep(interval)
    except KeyboardInterrupt:
        print("\nStopped.")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    s = Settings.from_env(LAB_ENV)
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

    inv_path = args.inventory or default_inventory()
    try:
        inv = Inventory.load(inv_path)
    except (OSError, ValueError) as e:
        log(f"[!] Could not load inventory {inv_path}: {e}")
        return 1

    log(f"[*] Inventory: {os.path.basename(inv_path)}")
    if not args.replay and not s.splunk_pass and sys.stdin.isatty():
        s.splunk_pass = getpass.getpass(f"Splunk password for {s.splunk_user}@{s.splunk_url}: ")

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
            for line in check_lab(client, s, inv):
                print(line)
        except SplunkError as e:
            log(f"[!] {e}")
            return 1
        return 0 if analyst or args.no_llm else 1

    if args.watch is not None:
        return watch(client, s, inv, analyst, args.only, out_dir, max(5, args.watch))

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
