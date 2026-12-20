# Triage Walkthrough: AD Enumeration (BloodHound) Alert

This works the `AD Enumeration - BloodHound Detection` alert end to end — and then documents the moment the AI triage flipped its verdict on an identical alert. That flip is the most important thing this project has caught, because it's the difference between "AI triage is impressive" and "AI triage is safe to trust."

## Step 2 — Identify (the 5 W's)

| W | Answer |
|---|---|
| **What** | One account enumerated 4 distinct security groups in rapid succession — the BloodHound signature |
| **Where** | DC01 — the Domain Controller |
| **When** | Clustered within ~1 second (confirmed by raw 4799 timestamps) |
| **Who** | Account `jsmith`; groups: Administrators, Distributed COM Users, Remote Desktop Users, Remote Management Users |
| **How** | `bloodhound-python -c All` over LDAP, using a credential compromised earlier |

## Reading the raw 4799 event

| Field | Value | Meaning |
|---|---|---|
| `Account_Name` | `jsmith` | The account doing the enumerating — likely compromised, not a real admin |
| `Group_Name` | (4 privileged groups) | Exactly the groups that grant a path onto a host |
| `Caller Process` | *(blank)* | No interactive local process — came over the network |
| Timestamps | all within 1s | A human doesn't open four group properties in one second. A tool does. |

## Step 5 — Classify

| If you see... | Verdict |
|---|---|
| One account enumerating many privileged groups in seconds | **True Positive** (recon in progress) |
| A real 4624 success from the same account somewhere unexpected | **True Positive — Incident** (credential is being actively used) |
| A monitoring tool with a documented maintenance window | **Benign True Positive** |
| An admin genuinely clicking through group memberships | **False Positive** (but almost never this fast) |

This case → **True Positive.** `jsmith` is a low-priv user with no business reason to enumerate privileged groups programmatically.

## Handing it to the AI

The whole point of this project is the local LLM doing the first-pass triage. Alert facts get pulled straight from Splunk's REST API and fed to `llama3.2:1b` with a grounded, rule-constrained prompt. I ran the same alert through twice, and I did not expect what happened.

**First run:**

```
VERDICT: True Positive
CONFIDENCE: High
SEVERITY: Critical
REASONING: The attacker is using BloodHound/SharpHound... the rapid succession of
queries against Administrators, Distributed COM Users, Remote Desktop Users, and
Remote Management Users suggests the attacker is mapping paths to Domain Admin.
RECOMMENDED ACTION:
- Immediately isolate and contain DC01.
- Investigate jsmith's activity to understand scope and intent.
- Notify IT and the security team.
```

Spot on. Right verdict, right severity, named the tool, named the goal. If a junior analyst handed me that I'd be happy.

**Second run — same model, same prompt, same alert (if anything a stronger signal, 16 enumeration events vs 8):**

```
VERDICT: False Positive
CONFIDENCE: High
SEVERITY: Low
REASONING: ...the event is more likely to be an anomaly or a false positive
rather than an actual enumeration attempt.
RECOMMENDED ACTION:
- Immediately isolate the DC01 host and limit access to the Active Directory domain.
```

![The AI flipped to False Positive on the same alert](../screenshots/13-bloodhound-ai-triage.png)

It flipped. True Positive to False Positive, Critical to Low, on an identical alert. Nothing about the facts changed — the second run actually had *more* enumeration events, which should make it more suspicious, not less.

## What this actually proves

This is a better finding than "the AI got it right," and it's the true one. Three things are wrong with that second run, and each matters on its own:

| Problem | What it means |
|---|---|
| **Non-determinism** | Same input, opposite verdict. The model samples from a probability distribution; a borderline call can land either way between runs. |
| **Uncalibrated confidence** | Both runs said `CONFIDENCE: High`. It is just as confident when wrong as when right, so the confidence field tells you nothing. |
| **Self-contradiction** | The second run says False Positive / Low, then tells me to *isolate the Domain Controller*. The verdict and the action disagree. It is imitating the shape of a SOC report, not reasoning about the case. |

The rule-heavy prompt narrows the model's range a lot — it is why the first run was good, and why even the bad run still smelled the enumeration enough to suggest isolation. But narrowing is not pinning. A 1B model will not give you the same answer every time, and you cannot tell from the output which run you got.

## Why the human stays in the loop

This is the whole architecture argument in one screenshot. If I had wired this pipeline to auto-close alerts on the AI verdict, the second run would have **closed live Domain Admin recon as a false positive** and moved on. The attacker keeps mapping the domain, uninterrupted, because a language model rolled the dice differently the second time.

So the AI verdict is a *draft*. It drafts fast and in a clean, consistent format, which genuinely saves the analyst time. The analyst still makes the call. Here the analyst verdict was True Positive both times, because the facts don't change just because the model's output did.

## The next step this points to

You can't call a verdict reliable by showing one good run. The roadmap item this creates: an **evaluation harness that runs each alert through the model N times and measures how often the verdict agrees with ground truth and with itself.** A detection whose AI verdict flips run-to-run is one you never connect to automated response — and now I have the evidence for exactly why.

## Step 6 — Decide & Document

### Example ticket

```
[HIGH] Active Directory enumeration against DC01

Technique: MITRE T1087.002 (Account Discovery: Domain Account)
Target: DC01 (Domain Controller)
Account: jsmith (low-priv — no business reason to enumerate privileged groups)
Groups enumerated: Administrators, Distributed COM Users, Remote Desktop Users,
                   Remote Management Users
Events: 4799 group-enumeration events clustered within ~1 second
        (8 on first collection, 16 after a second run)

Enrichment:
- jsmith is a standard user account, not an administrator
- Enumeration pattern (many privileged groups, sub-second) = automated tooling
- Consistent with BloodHound/SharpHound collection

AI first-pass triage (llama3.2:1b): UNRELIABLE — flipped between True Positive/Critical
        and False Positive/Low across identical runs. Verdict not trusted for closure.
Analyst verdict (overrides AI): True Positive

Verdict: True Positive | Severity: High
Actions: (1) disabled jsmith pending investigation, (2) hunted for 4624 successes
         from jsmith across all hosts, (3) notified pentest team to confirm,
         (4) reviewing whether the credential was phished or sprayed
Escalation: routed to L2 — attacker has a valid credential and is mapping the domain.
```
