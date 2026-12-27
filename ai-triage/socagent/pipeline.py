"""The pipeline, end to end."""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from typing import List, Optional

from .config import Settings
from .correlation import correlate
from .decision import decide
from .detections import DETECTIONS, Alert, build_alert
from .enrichment import Enricher
from .evidence import build_evidence
from .inventory import Inventory
from .llm import Analyst
from .prompts import build_user_prompt
from .report import CaseResult
from .scoring import assess
from .splunk import SplunkError


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def run_detections(client, s: Settings, inv: Inventory, only: Optional[List[str]] = None) -> List[Alert]:
    alerts: List[Alert] = []
    worked, errors = 0, []
    for det in DETECTIONS:
        if only and det.id not in only:
            continue
        if not det.enabled(inv):
            log(f"[-] {det.name}: skipped (no honey SPNs in inventory)")
            continue
        try:
            rows = client.search(f"detect.{det.id}", det.spl(s, inv))
        except Exception as e:  # noqa: BLE001 - one broken search must not stop the others
            log(f"[!] {det.name}: search failed: {e}")
            errors.append(str(e))
            continue
        worked += 1
        made = 0
        for row in rows:
            alert = build_alert(det, row, f"A{len(alerts) + 1}", s, inv)
            if alert:
                alerts.append(alert)
                made += 1
        log(f"[{'!' if made else '+'}] {det.name}: {made} alert(s)")
    if errors and not worked:
        # Never report 'all clear' when nothing was actually searched
        raise SplunkError(f"Every detection search failed, so nothing was checked: {errors[0]}")
    return alerts


def run(client, s: Settings, inv: Inventory, analyst: Optional[Analyst],
        only: Optional[List[str]] = None, run_tag: Optional[str] = None,
        seen: Optional[set] = None) -> List[CaseResult]:
    run_tag = run_tag or datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
    log("[*] Running detections...")
    alerts = run_detections(client, s, inv, only)
    if not alerts:
        return []

    log(f"[*] Enriching and correlating {len(alerts)} alert(s)...")
    enricher = Enricher(client, s, inv)
    cases = correlate(alerts, enricher, inv, run_tag)
    log(f"[*] {len(cases)} case(s) after correlation")

    results: List[CaseResult] = []
    for case in cases:
        if seen is not None:
            # Watch mode: only analyse a case again when something new joins it
            facts = {(a.detection.id, a.actor) for a in case.alerts}
            facts |= {("compromised", acct) for acct in case.compromised}
            if facts <= seen:
                continue
            seen |= facts
        risk = assess(case, inv)
        evidence = build_evidence(case, risk, s)
        result = None
        if analyst is not None:
            log(f"[*] {case.id}: AI analysis ({s.model}, {s.votes} run(s))...")
            prompt = build_user_prompt(case, evidence, risk.floor)
            result = analyst.analyze(prompt, {e.id for e in evidence}, {t.id for t in case.techniques})
            if result.failure:
                log(f"[!] {case.id}: {result.failure}")
        decision = decide(case, risk, result, s)
        results.append(CaseResult(case, risk, evidence, decision, result))
    return results
