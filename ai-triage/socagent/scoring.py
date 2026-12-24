"""Deterministic risk scoring (risk-based alerting style).

This runs without the LLM and decides a severity FLOOR. The model can raise
severity but never lower it below the floor. That is the fix for the failure
in evaluation/ai-failures.md where the model talked itself from Critical into
'no action' because the source was a pentest box.

Every point is explained, so an analyst can see why a case scored what it did.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List

from .correlation import Case
from .inventory import Inventory

SEVERITIES = ["Low", "Medium", "High", "Critical"]


def severity_rank(sev: str) -> int:
    try:
        return SEVERITIES.index(sev)
    except ValueError:
        return 0


def severity_for(score: int) -> str:
    if score >= 85:
        return "Critical"
    if score >= 65:
        return "High"
    if score >= 40:
        return "Medium"
    return "Low"


@dataclass
class RiskFactor:
    points: int
    reason: str


@dataclass
class RiskAssessment:
    score: int
    floor: str
    factors: List[RiskFactor] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        return "True Positive" if self.score >= 40 else "Needs Human Review"


def assess(case: Case, inv: Inventory) -> RiskAssessment:
    factors: List[RiskFactor] = []

    top = max(case.alerts, key=lambda a: a.detection.base_risk)
    factors.append(RiskFactor(top.detection.base_risk,
                              f"Highest-risk detection: {top.detection.name} ({top.detection.technique.id})"))

    extra = len(case.techniques) - 1
    if extra > 0:
        factors.append(RiskFactor(15 * extra,
                                  f"Multi-stage: {len(case.techniques)} distinct ATT&CK techniques by the same actor"))

    if case.compromised:
        factors.append(RiskFactor(25, "Credential confirmed compromised: sprayed account(s) "
                                      f"{', '.join(sorted(case.compromised))} then logged on successfully"))

    involved = case.accounts | case.compromised
    priv = sorted(a for a in involved if a in inv.privileged_accounts)
    if priv:
        factors.append(RiskFactor(15, f"Privileged account involved: {', '.join(priv)}"))

    roasted = {t for a in case.alerts if a.detection.technique.id == "T1558.003" for t in a.targets}
    priv_svc = sorted(t for t in roasted if t in inv.privileged_accounts)
    if priv_svc:
        factors.append(RiskFactor(10, f"Privileged service account(s) targeted for ticket cracking: {', '.join(priv_svc)}"))

    for ip in sorted(case.ips):
        asset = inv.asset(ip)
        if asset is None:
            factors.append(RiskFactor(10, f"Source {ip} is not in the asset inventory"))
        elif asset.authorized_scanner:
            factors.append(RiskFactor(0, f"Source {ip} is listed as an authorized scanner. This does NOT lower "
                                         "severity: respond first, verify authorization second"))

    first_time = []
    for acct, ctx in case.account_ctx.items():
        for code, n in ctx.baseline.items():
            if n == 0:
                first_time.append(f"{acct}/{code}")
    if first_time:
        factors.append(RiskFactor(10, "Behaviour not seen in the prior baseline window: " + ", ".join(sorted(first_time))))

    score = min(100, sum(f.points for f in factors))

    if "honey_spn" in case.detection_ids:
        factors.append(RiskFactor(0, "Honey SPN touched: decoy with no legitimate use, score forced to 100"))
        score = 100
    if "dcsync" in case.detection_ids and score < 85:
        factors.append(RiskFactor(0, "DCSync observed: severity floor forced to Critical"))
        score = max(score, 85)

    return RiskAssessment(score=score, floor=severity_for(score), factors=factors)
