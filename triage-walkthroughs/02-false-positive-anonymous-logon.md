# Case Study: The ANONYMOUS LOGON False Positive

> A false-positive investigation is worth more than another attack writeup — it proves you understand what the data actually means, not just how to run a tool.

## The scare

While working the password-spray alert, a pivot searched for successful logons (`EventCode=4624`) from the attacker's IP. It returned **three results** — which looks exactly like a confirmed breach.

```spl
index=* src="<attacker>" earliest=-24h
| stats count by sourcetype, host, EventCode | sort -count
```

| sourcetype | host | EventCode | count |
|---|---|---|---|
| WinEventLog | DC01 | 4625 | 15 |
| WinEventLog | DC01 | **4624** | **3** |

![Pivot showing 4624](../screenshots/09-pivot-eventcodes.png)

At first glance: *the spray succeeded three times — escalate to incident, isolate the DC, wake up IR.*

## The investigation

Drilling into the three "successful" logons:

```spl
index=windows host=DC01 EventCode=4624 src="<attacker>" earliest=-24h
| table _time, Account_Name, Logon_Type, Workstation_Name, src
```

![Anonymous logon](../screenshots/10-anonymous-logon-fp.png)

All three had `Account_Name = ANONYMOUS LOGON`.

## What actually happened

`ANONYMOUS LOGON` (with a null SID, `S-1-0-0`) is **SMB session-establishment noise**. When a client like `nxc` opens an SMB connection to spray credentials, Windows logs an anonymous session setup as a 4624 — *before* any real credential is validated and rejected. **No real account was ever authenticated.** The spray failed on every real account.

## The lesson

> Never trust `EventCode=4624` alone. Always exclude `ANONYMOUS LOGON` (and usually `SYSTEM`) when hunting for real attacker logons — otherwise every SMB scan on the network looks like a breach.

**Correct hunting query:**
```spl
index=windows EventCode=4624 Account_Name!="ANONYMOUS LOGON" Account_Name!="SYSTEM"
```

Running the corrected pivot returned **0 results** — confirming no compromise. Verdict: the spray alert was a true positive (the attack was real), but the "successful logon" pivot was a **false positive** caused by misreading telemetry.

## Why this matters for SOC automation

This is exactly the kind of context an unconstrained AI triage system would miss. An LLM counting "3 successful logons from an attacker IP" would happily escalate to a critical incident — and be wrong. Catching it required knowing a Windows logging quirk. **This is the human-in-the-loop argument in one real example.**
