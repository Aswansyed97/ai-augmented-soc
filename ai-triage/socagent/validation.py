"""Validate the model's output before anything trusts it.

Hard errors send the output back to the model with the specific problem
(a retry). Soft problems are repaired and written to the guardrail log, so
the report shows exactly what the validator changed.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

from .prompts import OUTPUT_SCHEMA, SEVERITIES, VERDICTS

LIST_FIELDS = ["evidence_cited", "mitre_techniques", "containment", "investigation", "escalation", "open_questions"]
TEXT_FIELDS = ["summary", "attack_narrative", "reasoning"]
_EID = re.compile(r"\bE(\d+)\b", re.IGNORECASE)
_TID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


@dataclass
class ValidationResult:
    output: Optional[Dict[str, Any]]
    errors: List[str] = field(default_factory=list)     # hard: retry
    repairs: List[str] = field(default_factory=list)    # soft: fixed and logged

    @property
    def ok(self) -> bool:
        return self.output is not None and not self.errors


def parse_json(text: str) -> Optional[Dict[str, Any]]:
    text = (text or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```[a-zA-Z]*\n?|```$", "", text).strip()
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", text, re.DOTALL)
        if not m:
            return None
        try:
            obj = json.loads(m.group(0))
        except json.JSONDecodeError:
            return None
    return obj if isinstance(obj, dict) else None


def _match_enum(value: Any, options: List[str]) -> Optional[str]:
    v = str(value or "").strip().lower()
    for o in options:
        if v == o.lower():
            return o
    return None


def _as_str_list(value: Any) -> List[str]:
    if isinstance(value, list):
        return [str(x).strip() for x in value if str(x).strip()]
    if isinstance(value, str) and value.strip():
        return [value.strip()]
    return []


def validate(raw_text: str, evidence_ids: Set[str], allowed_mitre: Set[str]) -> ValidationResult:
    obj = parse_json(raw_text)
    if obj is None:
        return ValidationResult(None, ["Response was not a valid JSON object."])

    errors: List[str] = []
    repairs: List[str] = []
    out: Dict[str, Any] = {}

    missing = [k for k in OUTPUT_SCHEMA["required"] if k not in obj]
    if missing:
        errors.append(f"Missing required fields: {', '.join(missing)}.")

    verdict = _match_enum(obj.get("verdict"), VERDICTS)
    if verdict is None:
        errors.append(f"verdict must be one of {VERDICTS}, got {obj.get('verdict')!r}.")
    out["verdict"] = verdict

    severity = _match_enum(obj.get("severity"), SEVERITIES)
    if severity is None:
        errors.append(f"severity must be one of {SEVERITIES}, got {obj.get('severity')!r}.")
    out["severity"] = severity

    conf = obj.get("confidence")
    try:
        conf = float(conf)
        if 1.0 < conf <= 100.0:
            repairs.append(f"confidence {conf} looked like a percentage; scaled to {conf / 100:.2f}.")
            conf = conf / 100.0
        if not 0.0 <= conf <= 1.0:
            errors.append("confidence must be between 0.0 and 1.0.")
    except (TypeError, ValueError):
        errors.append(f"confidence must be a number, got {obj.get('confidence')!r}.")
        conf = None
    out["confidence"] = conf

    for k in TEXT_FIELDS:
        out[k] = str(obj.get(k) or "").strip()
    if not out["summary"]:
        errors.append("summary is empty.")
    if not out["reasoning"]:
        errors.append("reasoning is empty.")

    for k in LIST_FIELDS:
        out[k] = _as_str_list(obj.get(k))

    # Evidence citations: every ID must exist
    cited: List[str] = []
    for item in out["evidence_cited"]:
        cited.extend(f"E{n}" for n in _EID.findall(item))
    cited = list(dict.fromkeys(cited))
    unknown = [c for c in cited if c not in evidence_ids]
    valid = [c for c in cited if c in evidence_ids]
    if unknown:
        repairs.append(f"Removed cited evidence that does not exist (hallucinated): {', '.join(unknown)}.")
    if not valid:
        errors.append("evidence_cited must list at least one real evidence ID (E1, E2, ...) from the case.")
    out["evidence_cited"] = valid

    # Reasoning that names evidence IDs which do not exist
    in_text = {f"E{n}" for n in _EID.findall(out["reasoning"] + " " + out["attack_narrative"])}
    ghost = sorted(in_text - evidence_ids, key=lambda x: int(x[1:]))
    if ghost:
        repairs.append(f"Reasoning refers to evidence that does not exist: {', '.join(ghost)}. Flagged.")

    # MITRE: only techniques that the detections actually observed
    techs: List[str] = []
    for item in out["mitre_techniques"]:
        techs.extend(_TID.findall(item))
    techs = list(dict.fromkeys(techs))
    bad = [t for t in techs if t not in allowed_mitre]
    if bad:
        repairs.append(f"Removed ATT&CK techniques not observed in this case: {', '.join(bad)}.")
    out["mitre_techniques"] = [t for t in techs if t in allowed_mitre] or sorted(allowed_mitre)

    # Finding 2 from evaluation/ai-failures.md: True Positive with no action is a contradiction
    if verdict == "True Positive":
        for k in ("containment", "escalation"):
            real = [x for x in out[k] if not re.fullmatch(r"(none|n/?a|no action.*)\.?", x.strip(), re.I)]
            if not real:
                errors.append(f"A True Positive needs at least one {k} step. 'None' is not valid.")
            out[k] = real

    return ValidationResult(out, errors, repairs)
