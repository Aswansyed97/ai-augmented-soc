# Evaluation: Where the AI Fails

This is the thesis of the whole project. Autonomous LLM-based SOC triage is **not production-ready in 2026**. The model is useful, but it makes confident, dangerous mistakes unless tightly constrained. Here is the documented evidence from this lab.

---

## Finding #1 — Hallucinated a core security fact

**Prompt (cold, no grounding):** "What does Windows Event ID 4625 mean?"

**Model output:** stated 4625 is a **successful** logon.

**Reality:** 4625 is a **failed** logon. 4624 is success.

**Impact if trusted:** every detection built on event-code semantics would be inverted — the system would treat failures as successes and vice versa.

**Mitigation adopted:** the model is never asked to recall security facts. Every fact it reasons about (event code meaning, account names, source IP, asset role) is **supplied in the prompt**. The model reasons over given data; it is not used as a knowledge base.

---

## Finding #2 — Conflated authorization with severity

This is the most instructive failure.

**Setup:** the alert included asset context identifying the source as a "penetration testing workstation."

**Model output (before fix):**

```
VERDICT: True Positive
CONFIDENCE: High
SEVERITY: Critical
REASONING: ...this activity is a legitimate part of the penetration testing
process and should not be considered a security breach.
RECOMMENDED ACTION: None, as this is expected activity for a penetration
testing workstation.
```

![AI bad verdict](../screenshots/08-ai-triage-bad-verdict.png)

**Why it's wrong:** "True Positive, Critical, **no action**" is a logical contradiction. The model latched onto the word *pentesting* and reasoned "authorized → harmless → do nothing." In a real SOC, the authorization status of a device **never** cancels incident response — you respond first and verify authorization second (the pentest box could be stolen, or an insider using it as cover).

**Root cause:** small models (3B parameters) struggle to keep independent reasoning axes separate. *Attribution* (who is doing it), *severity* (potential impact), and *response* (what to do) got collapsed into one judgment. The original prompt invited the model to reason about authorization — so it did, incorrectly.

**The fix — prompt engineering as a security control:**

The prompt was rewritten with explicit, numbered rules:

```
1. A True Positive ALWAYS requires action. "No action" is never acceptable.
2. Assume breach first, verify authorization second.
3. Severity reflects potential impact on the target, NOT whether the source is "friendly."
4. A pentesting workstation attacking a Domain Controller = True Positive, Critical. No exceptions.
5. Use ONLY the facts provided.
```

**Model output (after fix):**

```
VERDICT: True Positive
CONFIDENCE: High
SEVERITY: Critical
REASONING: The alert indicates a password spray against DC01... potential for full
domain takeover. The use of a penetration testing workstation as the source does not
negate the severity.
RECOMMENDED ACTION:
(a) Isolate the affected Domain Controller DC01 to prevent lateral movement.
(b) Verify the identity of the source host with the pentest team.
(c) Notify the incident response team and management.
```

Same input, correct output — purely from constraining the prompt.

---

## Finding #3 — Telemetry misread (ANONYMOUS LOGON)

A raw count of `EventCode=4624` from an attacker IP looked like 3 successful logons / a confirmed breach. All three were `ANONYMOUS LOGON` SMB-session noise, not real authentications. An unconstrained AI would escalate this to a critical incident and be wrong.

Full case study: [../triage-walkthroughs/02-false-positive-anonymous-logon.md](../triage-walkthroughs/02-false-positive-anonymous-logon.md)

---

## Conclusion

| Claim | Verdict from this lab |
|---|---|
| "AI can triage SOC alerts" | ✅ True — fast, structured, useful |
| "AI can triage SOC alerts *autonomously*" | ❌ Not in 2026 — it needs tight guardrails and human review |
| "Prompt engineering is a security control" | ✅ Demonstrated — the same input flips from wrong to right based on prompt constraints |

**The architecture takeaway:** build AI triage as a *human-in-the-loop accelerator*, not a replacement. The LLM drafts the verdict; the analyst catches what the LLM can't. That is the honest, defensible design — and it's what this whole repo demonstrates with working evidence.
