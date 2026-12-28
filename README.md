<p align="center">
  <img src="assets/banner.png" alt="AI-Augmented SOC" width="100%">
</p>

<p align="center">
  <a href="https://github.com/Aswansyed97/ai-augmented-soc/actions/workflows/ci.yml"><img src="https://github.com/Aswansyed97/ai-augmented-soc/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/SIEM-Splunk%20Enterprise-black" alt="Splunk">
  <img src="https://img.shields.io/badge/attacker-Kali%20Linux-557C94" alt="Kali">
  <img src="https://img.shields.io/badge/triage-Ollama%20(local%20LLM)-000000" alt="Ollama">
  <img src="https://img.shields.io/badge/mapped%20to-MITRE%20ATT%26CK-red" alt="MITRE ATT&CK">
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT">
</p>

# AI-Augmented SOC

Most "AI for security" demos show you the model getting it right and stop there. The part that
actually matters is what happens when it's confidently wrong.

So I built a home SOC lab to find out. It runs real Active Directory attacks — brute force,
password spraying, BloodHound enumeration — catches them in Splunk, and hands each alert to a
local LLM that triages it like a Tier-1 analyst. One question drove the build: can an LLM
actually do SOC triage, or does it just sound like it can?

Both, as it turns out. The model returns a clean verdict in seconds. It also hallucinated a core
Windows event ID, tagged a critical alert as "no action needed," and flipped its verdict on
identical input between two runs. Every one of those failures is still in this repo, documented.
Catching them is the skill this whole project is really about.

> **Scope:** everything here was run against machines I own, on an isolated lab network, for
> learning and defensive research. The IP addresses and passwords in screenshots are throwaway
> lab values. Don't run these techniques against anything you don't own or have written
> permission to test.

## What this demonstrates

- **Problem:** can a local LLM actually do SOC triage, or does it just sound like it can?
- **System:** Active Directory attacks from Kali land in Splunk, where SPL detections mapped to MITRE ATT&CK catch them; a local LLM then triages each case, wrapped in a deterministic rule engine and an output validator so the model can never close a case on its own.
- **Coverage:** a full attack chain of 8 ATT&CK techniques, from initial access to domain dominance and persistence, each with its own detection, correlated and triaged against live lab data.
- **Findings:** the model is fast and genuinely useful, and also nondeterministic and unsafe alone. It hallucinated a Windows event ID, cleared a Critical alert as "no action," and flipped its verdict on identical input. The guardrails exist because of those failures, which are documented here rather than hidden.
- **Limitations:** this is an enrichment and triage prototype, not a SOAR or a complete incident-response platform. Detections are tuned for the lab, and precision/recall against large-scale benign traffic is future work.

## The lab

| Machine | Role | Notes |
|---|---|---|
| DC01 | Domain Controller (victim) | Windows Server 2022, domain `lab.local`, Sysmon + Splunk Universal Forwarder |
| Splunk | SIEM | Splunk Enterprise on Ubuntu Server 24.04 (receiver 9997, UI 8000, REST API 8089) |
| Kali | Attacker | NetExec (`nxc`) for the SMB attacks |
| Ollama | Triage LLM | `llama3.2` running locally, free, no API key |

## How it works

```mermaid
flowchart LR
    A["Kali (attacker)"] -->|password spray over SMB| B["DC01 (Domain Controller)"]
    B -->|Security + Sysmon logs| C["Universal Forwarder"]
    C -->|port 9997| D["Splunk Enterprise"]
    D -->|scheduled SPL detection| E["Triggered alert"]
    E -->|REST API 8089| F["triage agent (v2)"]
    F -->|grounded prompt| G["Ollama / llama3.2"]
    G -->|verdict, severity, action| H["Triage report"]
    H -.->|I review and override| I["Analyst"]
```

## Contents

- [Chapter 1 — Brute force detection](detections/01-brute-force.md)
- [Chapter 2 — Password spray detection + alerting](detections/02-password-spray.md)
- [Chapter 3 — Active Directory enumeration / BloodHound](detections/03-bloodhound-enumeration.md)
- [Chapter 4 — Kerberoasting](detections/04-kerberoasting.md)
- [Chapter 4, part 2 — beating the RC4 detection (AES roasting, honey SPNs, risk scoring)](detections/04b-kerberoasting-advanced.md)
- [Chapter 5 — AS-REP Roasting](detections/05-asrep-roasting.md)
- [Chapter 6 — Pass-the-Hash and taking over the Domain Controller](detections/06-pass-the-hash.md)
- [Chapter 7 — Domain persistence: a backdoor Domain Admin](detections/07-domain-persistence.md)
- [The AI triage bridge](ai-triage/) and [the code explained line by line](ai-triage/code-explained.md)
- [Triage agent v2 — enrichment, correlation, rule-based severity floor and validated AI output](ai-triage/agent-v2.md)
- [Triage agent v2, live validation — the full attack chain run end to end](ai-triage/live-validation.md)
- [Triage walkthrough — working a spray alert like an analyst](triage-walkthroughs/01-password-spray-triage.md)
- [Case study — the false positive that nearly fooled me](triage-walkthroughs/02-false-positive-anonymous-logon.md)
- [Triage walkthrough — BloodHound, and the AI verdict that flipped](triage-walkthroughs/03-bloodhound-triage.md)
- [Where the AI failed](evaluation/ai-failures.md)
- [Every Splunk search I ran, explained step by step](reference/splunk-searches-explained.md)
- Learn from scratch: [every command explained](reference/commands-explained.md) · [Splunk & SPL](reference/splunk-spl-explained.md) · [Windows event IDs](reference/windows-event-ids.md)

## Walkthrough: password spray, start to finish

This is the whole loop for one attack. Every detection in the repo follows the same shape:
run the attack, catch it in Splunk, triage it with the AI, decide what to do.

### 1. The attack

A password spray tries one password against many accounts, instead of many passwords against
one. That keeps it under the account-lockout threshold while still giving the attacker a lot of
chances. It's still one of the most common ways into a domain.

```bash
nxc smb <DC01_IP> -u users.txt -p 'Fall2026!' --continue-on-success
```

| Part | What it does |
|---|---|
| `nxc smb` | NetExec against the SMB service (port 445) |
| `-u users.txt` | the list of usernames to try |
| `-p 'Fall2026!'` | one password, sprayed across all of them |
| `--continue-on-success` | keep going after a hit, to see the full blast radius |

![Password spray from Kali](screenshots/01-password-spray-attack.png)

### 2. The detection

The idea: a real user who mistypes their password fails on one account. An attacker spraying
fails across many different accounts from one IP. So I count distinct accounts per source.

```spl
index=windows EventCode=4625 host=DC01 earliest=-60m
| stats values(Account_Name) as all_names by src
| eval accounts=mvfilter(all_names!="-")
| eval users_hit=mvcount(accounts)
| where users_hit > 3
```

![Detection result](screenshots/02-detection-result.png)

This one tripped me up at first. The `Account_Name` field on a 4625 event holds two values,
the subject (usually `-`) and the real target. Filtering `Account_Name!="-"` up front threw
away every event, because every event contains a `-`. I had to strip it after `stats` with
`mvfilter` instead. Full detail in [Chapter 2](detections/02-password-spray.md).

### 3. The AI triage

`triage_live.py` pulls the detection straight from Splunk's REST API, drops the facts into a
prompt, and sends it to the local model. It comes back with a structured verdict:

```
VERDICT: True Positive
CONFIDENCE: High
SEVERITY: Critical
REASONING: Password spray against DC01, five accounts failed in a short window. Potential for
full domain takeover. The source being a pentest workstation does not reduce the severity.
RECOMMENDED ACTION:
(a) Isolate DC01 to prevent lateral movement.
(b) Verify the source host with the pentest team.
(c) Notify incident response and management.
```

Code is in [ai-triage/](ai-triage/), explained line by line in
[code-explained.md](ai-triage/code-explained.md).

## What the AI got wrong

This is the part I care about most. If I'd stopped at "the AI gave a verdict," I'd have missed
the actual lesson.

**It conflated authorization with severity.** When the asset context said the source was a
pentest box, the model called it a True Positive, Critical, and then recommended no action,
because it decided the activity was "authorized." In a real SOC the authorization of a device
never cancels the response. You contain first and verify later. I fixed it by rewriting the
prompt with hard rules that keep severity and attribution as separate decisions.

![AI gave a contradictory verdict](screenshots/08-ai-triage-bad-verdict.png)

**It hallucinated a core fact.** Asked cold, the model said Event ID 4625 is a successful
logon. It's a failed logon. That's why the script never lets the model recall security facts,
it only reasons over facts I feed it.

**It flipped its verdict on identical input.** The clearest one. I ran the exact same BloodHound
alert through the exact same model and prompt twice. First run: True Positive, Critical. Second
run: False Positive, Low, with reasoning that contradicted itself and an action that still said
"isolate the DC." Both runs stamped CONFIDENCE: High. A one-billion-parameter model is
non-deterministic, and its confidence score is not calibrated to whether it's actually right.
This is the single best argument for keeping a human analyst on the verdict instead of
auto-closing on the model's call.

![The AI flipped to False Positive on the same alert](screenshots/13-bloodhound-ai-triage.png)

The full write-up, with the before and after, is in
[evaluation/ai-failures.md](evaluation/ai-failures.md).

## The false positive that nearly fooled me

While checking whether the spray succeeded, I searched for successful logons (4624) from the
attacker IP and got three hits. For a second it looked like a breach.

![Pivot showing 4624 hits](screenshots/09-pivot-eventcodes.png)

All three were `ANONYMOUS LOGON`, which is just SMB session noise, not a real authentication.
If I'd escalated on the raw count I'd have been wrong. The lesson: always exclude
`ANONYMOUS LOGON` when hunting real logons. Full case study
[here](triage-walkthroughs/02-false-positive-anonymous-logon.md).

![ANONYMOUS LOGON](screenshots/10-anonymous-logon-fp.png)

## ATT&CK reference

| Technique | ID | Status |
|---|---|---|
| [Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) | T1110.001 | documented |
| [Brute Force: Password Spraying](https://attack.mitre.org/techniques/T1110/003/) | T1110.003 | documented + alerting |
| [Account Discovery](https://attack.mitre.org/techniques/T1087/002/) | T1087.002 | done (BloodHound) |
| [Kerberoasting](https://attack.mitre.org/techniques/T1558/003/) | T1558.003 | done (+ detection evasion and hardening) |
| [AS-REP Roasting](https://attack.mitre.org/techniques/T1558/004/) | T1558.004 | done (detected + correlated in the triage agent) |
| [DCSync](https://attack.mitre.org/techniques/T1003/006/) | T1003.006 | done (detected + correlated in the triage agent) |
| [Pass-the-Hash](https://attack.mitre.org/techniques/T1550/002/) | T1550.002 | done (detected + correlated in the triage agent) |
| [Account Manipulation / backdoor Domain Admin](https://attack.mitre.org/techniques/T1098/) | T1098 | done (detected in the triage agent) |

## Defending against this

- Strong password policy, and block common seasonal passwords like `Fall2026!`
- MFA everywhere, especially on privileged accounts
- Smart lockout so a spray doesn't lock out real users
- Alert on distinct-account failures per source IP (the detection above)
- Keep Domain Controllers off general SMB exposure

## Known limitations and production hardening

This is a lab tool, and I built it to the scale a lab needs. It does a few things I'd change
before it went anywhere near real traffic, and I'm listing them here deliberately rather than
pretending they don't exist:

- **LLM inference is the main latency.** `stream=False` waits for the whole response, and a cold
  model load adds startup time. For one alert that's fine; at volume you'd keep the model warm in
  a persistent service and stream the output.
- **Blocking, broad Splunk search.** The `oneshot` search pulls the last 60 minutes and
  `stats values()` can get heavy on high-volume data. A real deployment would run bounded,
  bucketed searches on a schedule.
- **No batching/concurrency.** It triages detections one at a time. At scale you'd process them
  concurrently with a bounded worker pool.

What I did fix, because it mattered even at lab scale: added HTTP timeouts so a hung Splunk or
Ollama call can't block forever, made it loop over every detection instead of just the first,
and capped the account list going into the prompt.

## What's next

- AS-REP roasting (the sibling attack to Kerberoasting)
- Pass-the-hash and lateral movement detection
- An evaluation pass: run many attacks plus normal activity through the pipeline and score how
  often the AI gets it right

---

Built by Aswan as a hands-on project while studying for SOC analyst work.
