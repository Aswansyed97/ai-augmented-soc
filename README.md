# 🛡️ AI-Augmented SOC — Detecting Active Directory Attacks with an LLM Auto-Triage Pipeline

![Status](https://img.shields.io/badge/status-active-success)
![SIEM](https://img.shields.io/badge/SIEM-Splunk%20Enterprise-black)
![Attacker](https://img.shields.io/badge/attacker-Kali%20Linux-557C94)
![AI](https://img.shields.io/badge/LLM-Ollama%20(local)-000000)
![MITRE](https://img.shields.io/badge/mapped%20to-MITRE%20ATT%26CK-red)
![License](https://img.shields.io/badge/license-MIT-blue)

> A home SOC lab that runs **real Active Directory attacks**, detects them in **Splunk** with SPL mapped to **MITRE ATT&CK**, and then feeds every alert into a **locally-hosted Large Language Model** that triages it like a Tier-1 analyst — producing a verdict, severity, and recommended response.
>
> **The twist:** instead of pretending the AI is perfect, this project *documents where the AI fails* and shows how a human analyst catches it. That human-in-the-loop story is the whole point.

---

## 🎯 Why this project exists

In 2026, the #1 problem in a Security Operations Center isn't *detecting* attacks — it's **alert fatigue**. Analysts drown in thousands of alerts a day and burn out doing repetitive triage.

The industry's answer is "let AI triage the alerts." The honest truth is that today's LLMs are **genuinely useful but not trustworthy on their own** for security decisions. This lab proves both halves of that statement with working code and real evidence:

1. ✅ A local LLM *can* read a Splunk alert and produce a structured, defensible triage report in seconds.
2. ⚠️ That same LLM will *confidently make dangerous mistakes* unless it's tightly constrained — and this repo documents exactly how and why.

That's the difference between "I installed Splunk" and "I understand what SOC automation actually requires."

---

## 🏗️ Architecture

```mermaid
flowchart LR
    A["🔴 Kali Linux<br/>Attacker"] -->|"Password Spray<br/>(NetExec / SMB)"| B["🖥️ DC01<br/>Domain Controller<br/>Windows Server 2022"]
    B -->|"Windows Event Logs<br/>(Sysmon + Security)"| C["📡 Universal Forwarder"]
    C -->|"Port 9997"| D["🟢 Splunk Enterprise<br/>Ubuntu 24.04"]
    D -->|"SPL Detection<br/>mapped to MITRE"| E["🚨 Scheduled Alert"]
    E -->|"REST API :8089"| F["🐍 Python Bridge<br/>triage_live.py"]
    F -->|"Grounded Prompt"| G["🧠 Ollama LLM<br/>llama3.2 (local)"]
    G -->|"Verdict / Severity /<br/>Recommended Action"| H["📋 Triage Report"]
    H -.->|"Human reviews<br/>& catches AI errors"| I["👤 SOC Analyst"]
```

**The full pipeline:** `Attack → Windows logs → Splunk detection → Scheduled alert → Python bridge → Local LLM → Triage verdict → Human review`

---

## 🧰 Lab Environment

| Component | Role | Details |
|---|---|---|
| **DC01** | Victim / Domain Controller | Windows Server 2022, domain `lab.local`, Sysmon + Universal Forwarder |
| **Splunk Enterprise** | SIEM | Ubuntu Server 24.04, receiving on port 9997, UI on 8000, REST API on 8089 |
| **Kali Linux** | Attacker | NetExec (`nxc`) for SMB password spraying |
| **Ollama + llama3.2** | AI triage brain | Runs **locally and free** — no API keys, no cloud, no training required |
| **triage_live.py** | The bridge | Pulls live alerts from Splunk's REST API and sends them to the LLM |

> 💡 **On "using an LLM" vs "building an LLM":** This project uses a *pre-trained, open-weight model* pulled via Ollama and runs it locally. No model training, no GPU farm, no cost — just downloading a model and querying it over a local REST API.

---

## ⚔️ Walkthrough: Password Spray → Detection → AI Triage

This is the end-to-end flow for one attack. Every detection in this repo follows the same four-part structure: **Attack → Detection → AI Triage → Response.**

### 1️⃣ The Attack — Password Spraying `(MITRE T1110.003)`

A password spray tries **one password against many accounts** — the inverse of brute force — specifically to avoid account lockouts and stay under "5 failed attempts" thresholds. It remains one of the top initial-access techniques used by real intrusion sets.

```bash
nxc smb <DC01_IP> -u users.txt -p 'Fall2026!' --continue-on-success
```

| Flag | Purpose |
|---|---|
| `smb` | Target the SMB protocol (port 445) |
| `-u users.txt` | List of usernames to try |
| `-p 'Fall2026!'` | A single password sprayed across all of them |
| `--continue-on-success` | Don't stop on first hit — map the full blast radius |

![Password spray from Kali](screenshots/01-password-spray-attack.png)

> Five accounts (`administrator`, `jjsmith`, `sword`, `sservice`, `wayne`) all return `STATUS_LOGON_FAILURE` — the attack ran cleanly against the Domain Controller.

### 2️⃣ The Detection — Splunk SPL

```spl
index=windows EventCode=4625 host=DC01 earliest=-60m
| stats values(Account_Name) as all_names by src
| eval accounts=mvfilter(all_names!="-")
| eval users_hit=mvcount(accounts)
| where users_hit > 3
```

**The detection logic:** a legitimate user mistyping their password fails on **one** account. An attacker spraying fails across **many distinct accounts from a single source IP**. Counting distinct targeted accounts per source (`users_hit`) is the fingerprint.

![Detection result](screenshots/02-detection-result.png)

> One row, five accounts, one source IP — the password-spray signature, caught.

📄 **Full detection writeup →** [`detections/02-password-spray.md`](detections/02-password-spray.md)

### 3️⃣ The AI Triage

The detection result is pulled live from Splunk's REST API and sent to a local LLM with a grounded, rule-based prompt. The model returns:

```
VERDICT: True Positive
CONFIDENCE: High
SEVERITY: Critical
REASONING: The alert indicates a password spray attack against the Domain Controller
DC01, resulting in 5 distinct accounts failing logon attempts within a short timeframe.
This activity has the potential to lead to a full domain takeover. The use of a
penetration testing workstation as the source IP does not negate the severity.
RECOMMENDED ACTION:
(a) Isolate the affected Domain Controller DC01 to prevent further lateral movement.
(b) Verify the identity of the source host with the pentest team.
(c) Notify the incident response team and management of the breach.
```

🐍 **The bridge code →** [`ai-triage/triage_live.py`](ai-triage/triage_live.py)

### 4️⃣ The Response — Analyst Triage Playbook

📄 **Full triage walkthrough →** [`triage-walkthroughs/01-password-spray-triage.md`](triage-walkthroughs/01-password-spray-triage.md)

---

## 🧠 The Differentiator: Where the AI Failed (and How We Caught It)

This is the most important part of the project. Autonomous AI SOC triage is **not production-ready in 2026**, and here's the evidence.

### Finding #1 — The LLM hallucinated a core security fact

When asked cold (no grounding data), `llama3.2` stated that **Windows Event ID 4625 means a *successful* logon**. It is the opposite — 4625 is a **failed** logon (4624 is success). 

**Lesson:** never trust an LLM's recall of security facts. Ground every decision in data you provide.

### Finding #2 — The LLM conflated *authorization* with *severity*

Given the asset context "penetration testing workstation," the model declared the event a **True Positive** with **Critical** severity — then recommended **`RECOMMENDED ACTION: None`**, reasoning it was "legitimate pentesting."

![AI bad verdict](screenshots/08-ai-triage-bad-verdict.png)

> A True Positive that needs "no action" is a logical contradiction — and in a real SOC, a dangerous one. The authorization status of a device never cancels incident response.

**The fix:** rewrote the prompt with explicit, numbered rules forcing the model to treat *attribution* and *severity* as independent axes, and to never output "no action" for a True Positive. After the fix, the verdict corrected to a full containment → verify → notify response (shown above in step 3).

📄 **Full evaluation writeup →** [`evaluation/ai-failures.md`](evaluation/ai-failures.md)

### Finding #3 — A pivot nearly caused a false incident

While hunting for successful logons from the attacker IP, a raw `EventCode=4624` search returned **3 "successful logons"** — looking like a confirmed breach.

![Pivot showing 4624](screenshots/09-pivot-eventcodes.png)

On inspection, all three were **`ANONYMOUS LOGON`** events — SMB session-establishment noise, not real authentications.

![Anonymous logon false positive](screenshots/10-anonymous-logon-fp.png)

**Lesson:** always exclude `ANONYMOUS LOGON` when hunting for real attacker logons, or every SMB scan looks like a breach.

```spl
EventCode=4624 Account_Name!="ANONYMOUS LOGON" Account_Name!="SYSTEM"
```

📄 **Full false-positive case study →** [`triage-walkthroughs/02-false-positive-anonymous-logon.md`](triage-walkthroughs/02-false-positive-anonymous-logon.md)

---

## 🗺️ MITRE ATT&CK Coverage

| Tactic | Technique | ID | Detection | Status |
|---|---|---|---|---|
| Credential Access | Brute Force | T1110.001 | ✅ | Documented |
| Credential Access | Password Spraying | T1110.003 | ✅ | Documented + alerting |
| Discovery | Account Discovery | T1087.002 | 🔜 | Roadmap (BloodHound) |
| Credential Access | Kerberoasting | T1558.003 | 🔜 | Roadmap |
| Credential Access | AS-REP Roasting | T1558.004 | 🔜 | Roadmap |
| Lateral Movement | Pass-the-Hash | T1550.002 | 🔜 | Roadmap |
| Credential Access | DCSync | T1003.006 | 🔜 | Roadmap |
| Defense Evasion | Clear Windows Event Logs | T1070.001 | 🔜 | Roadmap |

---

## 📚 Learn the Fundamentals

This repo is built to *teach*, not just to show off. Every command and concept used is explained from scratch — you don't need prior Splunk, Windows-logging, or Python knowledge to follow it:

| Reference | What it explains |
|---|---|
| [**Splunk & SPL explained**](reference/splunk-spl-explained.md) | What Splunk is, how data flows in, and every SPL command used — `index`, `EventCode`, the pipe `\|`, `stats`, `dc()`, `values()`, `eval`, `mvfilter`, `mvcount`, `where`, `table`, `sort`, time ranges, and CIM fields |
| [**Windows Event IDs**](reference/windows-event-ids.md) | The SOC analyst's event reference — 4624/4625/4776/4740, logon types, status/sub-status codes, and the ANONYMOUS LOGON trap |
| [**The triage code explained**](ai-triage/code-explained.md) | `triage_live.py` line by line — the Splunk REST API, `oneshot` mode, Basic Auth, the grounded prompt, and the Ollama call |

---

## 🎓 Skills Demonstrated

- **SIEM engineering** — Splunk data onboarding, field extraction, SPL detection authoring, scheduled alerting with throttling to prevent alert fatigue
- **Detection engineering** — mapping attacker behavior to MITRE ATT&CK and writing resilient, well-tuned detections
- **SOC analysis** — a repeatable 6-step triage framework, log-level analysis of Windows Security events, and real false-positive handling
- **Offensive security** — executing real AD attacks from Kali and understanding their telemetry footprint
- **Security automation** — integrating Splunk's REST API with a local LLM via Python
- **AI security engineering** — prompt engineering as a security control, and honest evaluation of where LLMs fail in a SOC context

---

## 📂 Repository Structure

```
ai-augmented-soc/
├── README.md                  ← you are here
├── architecture/              ← pipeline diagram & design notes
├── detections/                ← attack detections (SPL + MITRE mapping)
│   └── spl/                   ← raw, copy-pasteable SPL queries
├── ai-triage/                 ← the Python → LLM bridge
│   └── code-explained.md      ← the triage script, line by line
├── triage-walkthroughs/       ← analyst triage playbooks & case studies
├── evaluation/                ← honest writeup of where the AI fails
├── reference/                 ← learn-from-scratch guides (SPL, Windows events)
└── screenshots/               ← evidence from the live lab
```

---

## 🚧 Roadmap

This is an actively growing project. Planned next chapters:

- [ ] **BloodHound / SharpHound** AD enumeration (`T1087`) — the recon every real attacker runs
- [ ] **Kerberoasting & AS-REP Roasting** — offline credential cracking
- [ ] **Pass-the-Hash & lateral movement** detection
- [ ] **DCSync & Golden Ticket** — domain-dominance techniques
- [ ] **Evaluation harness** — run N attacks + benign activity through the pipeline and score AI precision/recall
- [ ] A Splunk **dashboard** tying all detections together

---

## ⚠️ Disclaimer

This is a self-contained home lab. Every attack shown here was executed against machines I own, on an isolated network, for educational and defensive-research purposes. Do not use these techniques against systems you do not own or have explicit written authorization to test.

---

*Built as a hands-on portfolio project for SOC Analyst / Security Analyst roles.*
