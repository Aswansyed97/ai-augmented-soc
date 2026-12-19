# Triage Walkthrough: Password Spray Alert

This is how a SOC analyst works the `Password Spray - DC01` alert from the moment it fires. Every alert runs through the same **6-step triage framework**.

## The framework

| Step | Question | Action |
|---|---|---|
| 1. Acknowledge | Is this mine? | Claim the alert, start the clock (SLA) |
| 2. Identify | What / Where / When / Who / How? | Read the alert + raw log |
| 3. Enrich | What's the context? | Look up the IP, user, host |
| 4. Correlate | What else is happening? | Pivot for related activity |
| 5. Classify | TP / FP / Benign TP? | Decide the verdict |
| 6. Decide & Document | Close, escalate, or declare incident? | Write the ticket |

---

## Step 2 — Identify (the 5 W's)

| W | Answer |
|---|---|
| **What** | Password spray — 5 distinct accounts failed logon within 60 min |
| **Where** | DC01 — the Domain Controller (highest-value asset) |
| **When** | Clustered within ~1 second (confirmed by raw 4625 timestamps) |
| **Who** | Source IP `<attacker>`; accounts: administrator, jjsmith, sservice, sword, wayne |
| **How** | SMB (port 445), NTLM, Logon Type 3, "Unknown user name or bad password" |

## Reading the raw 4625 event

A single failed-logon event tells an analyst a lot:

| Field | Value | Meaning |
|---|---|---|
| `Sub Status` | `0xC000006A` | **Wrong password** — the username is VALID. (vs `0xC0000064` = user doesn't exist) |
| `Workstation Name` | *(blank)* | Real Windows clients send a hostname. Blank = **attacker tool** (nxc/impacket) |
| `Logon Type` | `3` | Network logon (SMB/WMI/remote), not interactive |
| `Caller Process` | `-` / `0x0` | No local process — came over the network |

> The `0xC000006A` sub-status is the scary bit: it means the attacker has **valid usernames** and is only missing the password.

## Step 3 & 4 — Enrich & Correlate (the pivots)

**Pivot 1 — what else is this IP doing?**
```spl
index=* src="<attacker>" earliest=-24h
| stats count by sourcetype, host, EventCode | sort -count
```

**Pivot 2 — did they succeed? (the most important question)**
```spl
index=windows EventCode=4624 src="<attacker>" Account_Name!="ANONYMOUS LOGON" earliest=-24h
```
> `4624` = successful logon. Any real result here from an attacker IP → **declare an incident.**
> ⚠️ Always exclude `ANONYMOUS LOGON` — see [02-false-positive-anonymous-logon.md](02-false-positive-anonymous-logon.md).

## Step 5 — Classify

| If you see... | Verdict |
|---|---|
| Only failed 4625s matching the spray | **True Positive** (attempt, no success) |
| A real 4624 from the same IP after the sprays | **True Positive — Incident** (attacker is in) |
| Source is a scheduled scanner on a maintenance window | **Benign True Positive** |
| One employee mistyping their own password | **False Positive** |

This case → **True Positive.** No real successful logon found.

## Step 6 — Decide & Document

**Escalation rule:** target is a Domain Controller (crown-jewel asset) → escalate to L2 even without confirmed compromise, because the attacker is *targeting critical infrastructure*.

### Example ticket

```
[HIGH] Password spray against DC01

Technique: MITRE T1110.003 (Password Spray)
Target: DC01 (Domain Controller - crown jewel)
Accounts: administrator, jjsmith, sservice, sword, wayne
Source: <attacker IP>

Enrichment:
- No real successful logons (4624, excl. ANONYMOUS LOGON) from source in 24h
- No other host activity from source
- Sub-status 0xC000006A on several = valid usernames, wrong passwords

Verdict: True Positive | Severity: High
Actions: (1) contained source at firewall, (2) verified w/ pentest team,
         (3) monitoring for repeat, (4) reset notifications for targeted accounts
Escalation: routed to L2 per DC-targeting policy.
```
