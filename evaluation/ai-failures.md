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

**Why it's wrong:** "True Positive, Critical, **no action**" is a logical contradiction. The model latched onto the word *pentesting* and reasoned "authorized  harmless  do nothing." In a real SOC, the authorization status of a device **never** cancels incident response — you respond first and verify authorization second (the pentest box could be stolen, or an insider using it as cover).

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

## Finding #4 — Flipped its verdict on identical input

This is the one that should make anyone think twice about autonomous triage.

**Setup:** the BloodHound / AD enumeration alert (one account, `jsmith`, enumerating four privileged groups on DC01). I sent it through the pipeline, same model (`llama3.2:1b`), same prompt, same detection — twice.

**First run:**

```
VERDICT: True Positive
CONFIDENCE: High
SEVERITY: Critical
REASONING: The attacker is using BloodHound/SharpHound... mapping paths to Domain Admin.
```

**Second run (identical alert, if anything a stronger signal — 16 enumeration events vs 8):**

```
VERDICT: False Positive
CONFIDENCE: High
SEVERITY: Low
REASONING: ...the event is more likely to be an anomaly or a false positive rather
than an actual enumeration attempt.
RECOMMENDED ACTION:
- Immediately isolate the DC01 host and limit access to the Active Directory domain.
```

![AI flipped to False Positive](../screenshots/13-bloodhound-ai-triage.png)

**Why it's wrong — three separate problems in one output:**

1. **Non-determinism.** Same input, opposite verdict. A True Positive became a False Positive with no change in the facts. More events (16 vs 8) should raise suspicion, not lower it.
2. **Uncalibrated confidence.** Both runs said `CONFIDENCE: High`. The model is equally confident when right and when wrong, so the confidence field carries no real information.
3. **Self-contradiction.** The second run declared a False Positive, Low severity — then told me to *immediately isolate the Domain Controller*. The verdict and the recommended action disagree with each other. It's pattern-matching the shape of a SOC report, not reasoning about the case.

**Root cause:** small models sample from a probability distribution. Even at the same settings, a borderline-framed decision can land on either side between runs. The grounded, rule-heavy prompt (Finding #2) narrows that distribution a lot, but it does not pin it to a single answer every time.

**Mitigation adopted:** the AI verdict is a *draft*, never an auto-close. The analyst makes the final call, and the verdict field is treated as a suggestion to be checked, not a decision. The next step on the roadmap is an **evaluation harness that runs each alert N times and measures verdict stability** — a detection whose AI verdict flips run-to-run is one you never wire to automated response.

---

## Conclusion

| Claim | Verdict from this lab |
|---|---|
| "AI can triage SOC alerts" |  True — fast, structured, useful |
| "AI can triage SOC alerts *autonomously*" |  Not in 2026 — it needs tight guardrails and human review |
| "The same alert gives the same verdict every time" |  No — identical input flipped True Positive to False Positive between runs (Finding #4) |
| "Prompt engineering is a security control" |  Demonstrated — the same input flips from wrong to right based on prompt constraints |

**The architecture takeaway:** build AI triage as a *human-in-the-loop accelerator*, not a replacement. The LLM drafts the verdict; the analyst catches what the LLM can't. That is the honest, defensible design — and it's what this whole repo demonstrates with working evidence.
