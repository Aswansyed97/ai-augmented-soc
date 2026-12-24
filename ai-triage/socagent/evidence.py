"""Turn a case into numbered evidence items (E1, E2, ...).

The model must cite these IDs. The validator then checks every cited ID
exists, which catches a model that invents evidence.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List

from .config import Settings
from .correlation import Case
from .events import logon_type, meaning
from .scoring import RiskAssessment
from .util import fmt_ts, join_capped, sanitize


@dataclass
class Evidence:
    id: str
    source: str
    text: str


def build_evidence(case: Case, risk: RiskAssessment, s: Settings) -> List[Evidence]:
    items: List[Evidence] = []

    def add(source: str, text: str) -> None:
        items.append(Evidence(f"E{len(items) + 1}", source, sanitize(text, limit=600)))

    for a in case.alerts:
        for line in a.evidence:
            add(f"detection:{a.detection.id} ({a.id})", line)

    for ip, ictx in sorted(case.ip_ctx.items()):
        if ictx.failed:
            add(f"enrichment:ip:{ip}",
                f"Last {s.context_window.lstrip('-')} from {ip}: failed logons for "
                f"{join_capped(sorted(ictx.failed), s.max_list)}.")
        real = [r for r in ictx.successes]
        if real:
            parts = [f"{r.account} x{r.count} ({logon_type(r.logon_type)}, first {fmt_ts(r.first_seen)})" for r in real]
            add(f"enrichment:ip:{ip}", f"Successful logons (4624) from {ip} by real accounts: {'; '.join(parts)}.")
        if ictx.compromised:
            add(f"enrichment:ip:{ip}",
                f"Account(s) {', '.join(ictx.compromised)} FAILED from {ip} and then SUCCEEDED from {ip}: "
                f"the spray found a valid password.")
        elif ictx.failed and not real:
            add(f"enrichment:ip:{ip}", f"No successful logon by a real account from {ip} in the context window.")
        if ictx.anonymous_successes:
            add(f"enrichment:ip:{ip}",
                f"{ictx.anonymous_successes} 4624 events from {ip} were ANONYMOUS LOGON null sessions. "
                f"These are SMB noise, not a person authenticating, and are excluded from compromise checks.")
        add(f"enrichment:ip:{ip}",
            f"{ip} prior history ({s.baseline_window.lstrip('-')} before the detection window): "
            f"{ictx.baseline_events} logon events. Inventory: {ictx.description}.")

    for acct, ctx in sorted(case.account_ctx.items()):
        if ctx.tags:
            add(f"inventory:{acct}", f"Account '{acct}' inventory tags: {', '.join(ctx.tags)}.")
        if ctx.activity:
            parts = [f"{e.code} {meaning(e.code)} x{e.count}" for e in ctx.activity]
            add(f"enrichment:account:{acct}",
                f"Account '{acct}' activity in the last {s.context_window.lstrip('-')}: {'; '.join(parts)}.")
            if any(e.code == "4672" for e in ctx.activity):
                add(f"enrichment:account:{acct}",
                    f"Account '{acct}' received special privileges at logon (4672): it holds admin-equivalent rights.")
        if ctx.source_ips:
            add(f"enrichment:account:{acct}",
                f"Account '{acct}' authenticated from: "
                + ", ".join(f"{ip} ({n} events)" for ip, n in ctx.source_ips[: s.max_list]) + ".")
        for code, n in sorted(ctx.baseline.items()):
            if n == 0:
                add(f"baseline:{acct}",
                    f"Account '{acct}' generated no {code} ({meaning(code)}) events in the prior "
                    f"{s.baseline_window.lstrip('-')}: this behaviour is new for the account.")
            else:
                add(f"baseline:{acct}",
                    f"Account '{acct}' generated {n} {code} ({meaning(code)}) events in the prior "
                    f"{s.baseline_window.lstrip('-')}: the event type itself is not new for this account.")

    for link in case.links:
        add("correlation", f"Alerts linked because {link}.")

    for f in risk.factors:
        add("rules", f"Rule-based risk factor ({f.points:+d}): {f.reason}.")

    return items
