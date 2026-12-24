"""Final decision: combine the rules and the model, and say when a human must look.

The model writes the analysis; these rules override it where needed:
  - severity never drops below the rule floor
  - a model 'False Positive' on a High/Critical rule score becomes 'Needs Human Review'
  - a honey SPN hit is always a True Positive (decoys have no legitimate use)
  - low confidence, split votes, invented evidence or a failed model all route to a human

DCSync is deliberately NOT forced to True Positive. Entra ID (Azure AD) Connect
sync accounts replicate legitimately, so a model saying 'benign' there may be
right, but it is never allowed to close the case on its own.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .config import Settings
from .correlation import Case
from .llm import AnalystResult
from .playbooks import for_case
from .scoring import RiskAssessment, severity_rank


@dataclass
class Decision:
    verdict: str
    severity: str
    confidence: Optional[float]
    needs_review: bool
    review_reasons: List[str] = field(default_factory=list)
    guardrail_log: List[str] = field(default_factory=list)
    llm: Optional[Dict[str, Any]] = None
    playbook: Dict[str, List[str]] = field(default_factory=dict)
    ai_steps: Dict[str, List[str]] = field(default_factory=dict)


def decide(case: Case, risk: RiskAssessment, result: Optional[AnalystResult], s: Settings) -> Decision:
    playbook = for_case(case)
    log: List[str] = []
    reasons: List[str] = []

    if result is None or result.chosen is None:
        why = "AI analysis disabled (--no-llm)" if result is None else f"AI analysis failed: {result.failure}"
        reasons.append(why + "; verdict and severity come from the rule engine only.")
        return Decision(risk.verdict, risk.floor, None, True, reasons, log, None, playbook, {})

    out = result.chosen
    verdict, severity, conf = out["verdict"], out["severity"], out["confidence"]

    if severity_rank(severity) < severity_rank(risk.floor):
        log.append(f"Severity raised from {severity} to {risk.floor}: the model cannot go below the rule floor "
                   f"(risk score {risk.score}).")
        severity = risk.floor

    if "honey_spn" in case.detection_ids and verdict != "True Positive":
        log.append(f"Verdict changed from {verdict} to True Positive: a honey SPN has no legitimate use.")
        verdict = "True Positive"
    elif verdict in ("False Positive", "Benign True Positive") and risk.score >= 65:
        log.append(f"Verdict changed from {verdict} to Needs Human Review: the model dismissed a case the rules "
                   f"score {risk.score} ({risk.floor}). A model alone does not close a high-risk case.")
        reasons.append("Model and rule engine disagree on a high-risk case.")
        verdict = "Needs Human Review"

    if verdict == "Needs Human Review" and not reasons:
        reasons.append("The model asked for human review: it judged the evidence insufficient.")
    if conf is not None and conf < s.min_confidence:
        reasons.append(f"Model confidence {conf:.2f} is below the {s.min_confidence:.2f} threshold.")
    if result.valid_votes > 1 and result.agreement < 1.0:
        agree = round(result.agreement * result.valid_votes)
        reasons.append(f"Votes split: {agree} of {result.valid_votes} runs agreed on '{out['verdict']}'.")
    if len(result.votes) > result.valid_votes:
        reasons.append(f"{len(result.votes) - result.valid_votes} of {len(result.votes)} runs produced no valid output.")
    if any("hallucinated" in r or "does not exist" in r for r in result.repairs):
        reasons.append("The model cited evidence that does not exist; its reasoning needs checking.")

    log.extend(result.repairs)
    ai_steps = {k: out.get(k, []) for k in ("containment", "investigation", "escalation")}
    return Decision(verdict, severity, conf, bool(reasons), reasons, log, out, playbook, ai_steps)
