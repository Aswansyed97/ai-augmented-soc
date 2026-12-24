"""Local LLM analyst (Ollama) with structured output, retries and voting.

- Structured output: the JSON schema goes in Ollama's 'format' field, so the
  model is constrained to valid JSON of the right shape.
- Retries: if validation fails, the exact errors go back to the model.
- Self-consistency: with --votes 3 the case is analysed three times. If the
  verdicts disagree, the case goes to a human. A model that flips its answer
  on the same input (evaluation/ai-failures.md) cannot be trusted alone.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

from .config import Settings
from .prompts import OUTPUT_SCHEMA, SYSTEM_PROMPT
from .validation import validate


class LLMError(RuntimeError):
    pass


class OllamaClient:
    def __init__(self, settings: Settings):
        self.s = settings

    def _post(self, path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        req = urllib.request.Request(
            f"{self.s.ollama_url}{path}",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.s.http_timeout) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            body = e.read().decode(errors="replace")[:300]
            raise LLMError(f"Ollama HTTP {e.code}: {body}") from e
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            raise LLMError(f"Cannot reach Ollama at {self.s.ollama_url}: {e}") from e

    def chat(self, messages: List[Dict[str, str]], temperature: float, seed: int) -> str:
        data = self._post("/api/chat", {
            "model": self.s.model,
            "messages": messages,
            "stream": False,
            "format": OUTPUT_SCHEMA,
            "options": {"temperature": temperature, "seed": seed, "num_ctx": self.s.num_ctx},
        })
        return data.get("message", {}).get("content", "")

    def check(self) -> str:
        req = urllib.request.Request(f"{self.s.ollama_url}/api/tags")
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                models = [m.get("name", "") for m in json.loads(r.read()).get("models", [])]
        except Exception as e:  # noqa: BLE001
            raise LLMError(f"Cannot reach Ollama at {self.s.ollama_url}: {e}") from e
        wanted = {self.s.model} if ":" in self.s.model else {self.s.model, self.s.model + ":latest"}
        if not wanted & set(models):
            raise LLMError(f"Model '{self.s.model}' is not pulled. Run: ollama pull {self.s.model}")
        return f"Ollama reachable at {self.s.ollama_url}; model '{self.s.model}' available"


@dataclass
class VoteResult:
    output: Optional[Dict[str, Any]]
    attempts: int
    errors: List[str] = field(default_factory=list)
    repairs: List[str] = field(default_factory=list)


@dataclass
class AnalystResult:
    model: str
    votes: List[VoteResult]
    chosen: Optional[Dict[str, Any]]
    agreement: float           # share of valid votes that match the chosen verdict
    valid_votes: int
    latency_s: float
    failure: Optional[str] = None

    @property
    def repairs(self) -> List[str]:
        out: List[str] = []
        for i, v in enumerate(self.votes, 1):
            out.extend(f"vote {i}: {r}" for r in v.repairs)
        return out


class Analyst:
    def __init__(self, client, settings: Settings):
        self.client = client
        self.s = settings

    def _one_vote(self, user_prompt: str, evidence_ids: Set[str], allowed: Set[str],
                  temperature: float, seed: int) -> VoteResult:
        messages = [{"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user_prompt}]
        errors: List[str] = []
        for attempt in range(1, self.s.max_retries + 2):
            raw = self.client.chat(messages, temperature=temperature, seed=seed)
            result = validate(raw, evidence_ids, allowed)
            if result.ok:
                return VoteResult(result.output, attempt, errors, result.repairs)
            errors.append(f"attempt {attempt}: " + " ".join(result.errors))
            messages.append({"role": "assistant", "content": raw})
            messages.append({"role": "user", "content":
                             "Your JSON failed validation:\n- " + "\n- ".join(result.errors)
                             + "\nReturn the corrected JSON only."})
        return VoteResult(None, self.s.max_retries + 1, errors)

    def analyze(self, user_prompt: str, evidence_ids: Set[str], allowed: Set[str]) -> AnalystResult:
        start = time.time()
        votes: List[VoteResult] = []
        # One vote: deterministic. Several votes: some sampling so they can disagree.
        temperature = self.s.temperature if self.s.votes == 1 else max(self.s.temperature, 0.5)
        try:
            for i in range(self.s.votes):
                votes.append(self._one_vote(user_prompt, evidence_ids, allowed, temperature, self.s.seed + i))
        except LLMError as e:
            return AnalystResult(self.s.model, votes, None, 0.0, 0, time.time() - start, failure=str(e))

        valid = [v.output for v in votes if v.output]
        if not valid:
            return AnalystResult(self.s.model, votes, None, 0.0, 0, time.time() - start,
                                 failure="No valid output after retries")
        tally = Counter(v["verdict"] for v in valid)
        top_verdict, top_n = tally.most_common(1)[0]
        same = [v for v in valid if v["verdict"] == top_verdict]
        chosen = max(same, key=lambda v: v.get("confidence") or 0)
        return AnalystResult(self.s.model, votes, chosen, top_n / len(valid), len(valid), time.time() - start)
