"""Reports: a Markdown incident report and a JSON record per case, plus a console summary."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from .config import Settings
from .correlation import Case
from .decision import Decision
from .detections import STAGES
from .evidence import Evidence
from .llm import AnalystResult
from .scoring import RiskAssessment
from .util import dedupe, fmt_ts, spl_quote


@dataclass
class CaseResult:
    case: Case
    risk: RiskAssessment
    evidence: List[Evidence]
    decision: Decision
    analyst: Optional[AnalystResult]


def next_searches(case: Case, s: Settings) -> List[Dict[str, str]]:
    base = f"index={s.index} host={spl_quote(s.dc_host)} earliest={s.context_window}"
    out: List[Dict[str, str]] = []
    for acct in sorted(case.accounts | case.compromised):
        q = spl_quote(acct)
        out.append({
            "why": f"Everything '{acct}' did, in time order",
            "spl": f"{base} (Account_Name={q} OR Account_Name={spl_quote(acct + '@*')})\n"
                   f"| table _time EventCode Account_Name Service_Name Group_Name Source_Network_Address Client_Address Logon_Type\n"
                   f"| sort _time",
        })
    for ip in sorted(case.ips):
        out.append({
            "why": f"All logon activity from {ip}, grouped by outcome",
            "spl": f"{base} EventCode IN (4624,4625) (src={spl_quote(ip)} OR Source_Network_Address={spl_quote(ip)})\n"
                   f"| stats count min(_time) as first max(_time) as last by EventCode, Account_Name, Logon_Type",
        })
    roasted = sorted({t for a in case.alerts if a.detection.technique.id == "T1558.003" for t in a.targets})
    if roasted:
        names = " OR ".join(f"Account_Name={spl_quote(t)}" for t in roasted)
        out.append({
            "why": "Did a roasted service account get used afterwards? (a cracked ticket shows up as its logons)",
            "spl": f"index={s.index} host={spl_quote(s.dc_host)} EventCode=4624 earliest={s.context_window} ({names})\n"
                   f"| stats count min(_time) as first by Account_Name, Source_Network_Address, Logon_Type",
        })
    return out


def _md_escape(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def _bullets(items: List[str]) -> str:
    return "\n".join(f"- {i}" for i in items) if items else "- none"


def render_markdown(r: CaseResult, s: Settings) -> str:
    c, d, risk = r.case, r.decision, r.risk
    llm = d.llm or {}
    conf = f"{d.confidence:.2f}" if d.confidence is not None else "n/a"
    L: List[str] = []
    L.append(f"# {c.id}: {', '.join(t.name.split(': ')[-1] for t in c.techniques)}")
    L.append("")
    L.append("| Field | Value |")
    L.append("|---|---|")
    L.append(f"| Verdict | **{d.verdict}** |")
    L.append(f"| Severity | **{d.severity}** (rule floor {risk.floor}) |")
    L.append(f"| Risk score | {risk.score}/100 |")
    L.append(f"| Confidence | {conf} |")
    L.append(f"| Needs human review | {'YES' if d.needs_review else 'no'} |")
    L.append(f"| Window | {fmt_ts(c.first_seen)} to {fmt_ts(c.last_seen)} |")
    L.append(f"| Actor accounts | {_md_escape(', '.join(sorted(c.accounts)) or 'none identified')} |")
    L.append(f"| Actor source IPs | {_md_escape(', '.join(sorted(c.ips)) or 'none identified')} |")
    if c.compromised:
        L.append(f"| Confirmed compromised | {_md_escape(', '.join(sorted(c.compromised)))} |")
    L.append(f"| ATT&CK | {', '.join(t.id for t in c.techniques)} |")
    L.append("")
    if d.needs_review:
        L.append("## Why a human needs to review this")
        L.append(_bullets(d.review_reasons))
        L.append("")
    L.append("## Summary")
    L.append(llm.get("summary") or "Rule-based result only; no AI summary for this case.")
    L.append("")
    if llm.get("attack_narrative"):
        L.append("## What happened")
        L.append(llm["attack_narrative"])
        L.append("")
    L.append("## Attack chain")
    L.append("| # | Stage | Detection | Actor | First seen | Last seen | Events |")
    L.append("|---|---|---|---|---|---|---|")
    for a in c.alerts:
        L.append(f"| {a.id} | {a.detection.stage}. {STAGES[a.detection.stage]} | {a.detection.name} "
                 f"({a.detection.technique.id}) | {_md_escape(a.actor)} | {fmt_ts(a.first_seen)} | "
                 f"{fmt_ts(a.last_seen)} | {a.count} |")
    L.append("")
    if c.links:
        L.append("**Why these alerts are one case:**")
        L.append(_bullets(c.links))
        L.append("")
    if llm.get("reasoning"):
        L.append("## Analyst reasoning (AI)")
        L.append(llm["reasoning"])
        L.append("")
        L.append(f"Evidence relied on: {', '.join(llm.get('evidence_cited', [])) or 'none'}")
        L.append("")
    L.append("## Response")
    L.append("Playbook steps are written by hand and always apply. AI steps are additional suggestions.")
    L.append("")
    for k in ("containment", "investigation", "escalation"):
        L.append(f"### {k.capitalize()}")
        steps = [f"{x} *(playbook)*" for x in d.playbook.get(k, [])]
        pb_lower = {x.lower() for x in d.playbook.get(k, [])}
        steps += [f"{x} *(AI)*" for x in dedupe(d.ai_steps.get(k, [])) if x.lower() not in pb_lower]
        L.append(_bullets(steps))
        L.append("")
    if d.playbook.get("hardening"):
        L.append("### Hardening (after containment)")
        L.append(_bullets(d.playbook["hardening"]))
        L.append("")
    if llm.get("open_questions"):
        L.append("## Open questions")
        L.append(_bullets(llm["open_questions"]))
        L.append("")
    L.append("## Next searches")
    for q in next_searches(c, s):
        L.append(f"{q['why']}:")
        L.append("```spl")
        L.append(q["spl"])
        L.append("```")
    L.append("")
    L.append("## Risk factors (rule engine)")
    L.append("| Points | Reason |")
    L.append("|---|---|")
    for f in risk.factors:
        L.append(f"| {f.points:+d} | {_md_escape(f.reason)} |")
    L.append("")
    L.append("## Evidence")
    for e in r.evidence:
        L.append(f"- **{e.id}** `{e.source}` {e.text}")
    L.append("")
    L.append("## Guardrail log")
    if d.guardrail_log:
        L.append(_bullets(d.guardrail_log))
    elif d.llm is None:
        L.append("- No model output to check: rule engine only.")
    else:
        L.append("- No changes: the model output passed validation untouched.")
    L.append("")
    if r.analyst:
        a = r.analyst
        L.append("## Model run")
        L.append(f"- Model: `{a.model}`")
        L.append(f"- Runs: {len(a.votes)}, valid: {a.valid_votes}, agreement: {a.agreement:.0%}")
        L.append(f"- Attempts per run: {', '.join(str(v.attempts) for v in a.votes) or 'n/a'}")
        L.append(f"- Time: {a.latency_s:.1f}s")
        if a.failure:
            L.append(f"- Failure: {a.failure}")
    return "\n".join(L) + "\n"


def to_json(r: CaseResult) -> Dict[str, Any]:
    c, d = r.case, r.decision
    return {
        "case_id": c.id,
        "verdict": d.verdict,
        "severity": d.severity,
        "confidence": d.confidence,
        "needs_review": d.needs_review,
        "review_reasons": d.review_reasons,
        "risk": {"score": r.risk.score, "floor": r.risk.floor,
                 "factors": [{"points": f.points, "reason": f.reason} for f in r.risk.factors]},
        "window": {"first_seen": c.first_seen, "last_seen": c.last_seen},
        "actors": {"accounts": sorted(c.accounts), "ips": sorted(c.ips), "compromised": sorted(c.compromised)},
        "attack": {"techniques": [t.id for t in c.techniques], "campaign": c.is_campaign},
        "alerts": [{"id": a.id, "detection": a.detection.id, "technique": a.detection.technique.id,
                    "stage": a.detection.stage, "actor": a.actor, "first_seen": a.first_seen,
                    "last_seen": a.last_seen, "count": a.count, "targets": a.targets} for a in c.alerts],
        "links": c.links,
        "evidence": [{"id": e.id, "source": e.source, "text": e.text} for e in r.evidence],
        "ai": d.llm,
        "playbook": d.playbook,
        "guardrail_log": d.guardrail_log,
        "model": None if not r.analyst else {
            "name": r.analyst.model, "runs": len(r.analyst.votes), "valid": r.analyst.valid_votes,
            "agreement": r.analyst.agreement, "latency_s": round(r.analyst.latency_s, 2),
            "failure": r.analyst.failure},
    }


def write_reports(results: List[CaseResult], s: Settings, out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)
    paths = []
    for r in results:
        md = os.path.join(out_dir, f"{r.case.id}.md")
        js = os.path.join(out_dir, f"{r.case.id}.json")
        with open(md, "w", encoding="utf-8") as fh:
            fh.write(render_markdown(r, s))
        with open(js, "w", encoding="utf-8") as fh:
            json.dump(to_json(r), fh, indent=2)
        paths += [md, js]
    return paths


def console_summary(results: List[CaseResult]) -> str:
    if not results:
        return "[+] All clear: no detections fired."
    lines = ["", "=" * 72, f" {len(results)} case(s)", "=" * 72]
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    for r in sorted(results, key=lambda x: (order.get(x.decision.severity, 9), x.case.id)):
        d, c = r.decision, r.case
        flag = "  <- HUMAN REVIEW" if d.needs_review else ""
        conf = f"{d.confidence:.2f}" if d.confidence is not None else "n/a"
        lines.append(f"[{d.severity.upper():8}] {c.id}  {d.verdict}  score={r.risk.score}  conf={conf}{flag}")
        chain = list(dict.fromkeys(a.detection.technique.id for a in c.alerts))
        lines.append(f"           actor: {c.primary_actor}   chain: " + " -> ".join(chain))
        if d.llm and d.llm.get("summary"):
            lines.append(f"           {d.llm['summary']}")
    lines.append("=" * 72)
    return "\n".join(lines)
