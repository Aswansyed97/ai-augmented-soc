# Architecture & Design Notes

## The pipeline

```mermaid
flowchart TD
    A["🔴 Kali Linux — Attacker"] -->|"Password Spray (NetExec/SMB :445)"| B["🖥️ DC01 — Domain Controller<br/>Windows Server 2022 · lab.local"]
    B -->|"Security + Sysmon logs"| C["📡 Splunk Universal Forwarder"]
    C -->|":9997"| D["🟢 Splunk Enterprise<br/>Ubuntu Server 24.04"]
    D -->|"Scheduled SPL detection"| E["🚨 Triggered Alert<br/>(MITRE-mapped)"]
    E -->|"REST API :8089 (oneshot)"| F["🐍 triage_live.py"]
    F -->|"Grounded, rule-based prompt"| G["🧠 Ollama · llama3.2<br/>(local, free)"]
    G -->|"VERDICT / SEVERITY / ACTION"| H["📋 Triage Report"]
    H -.->|"reviews & overrides"| I["👤 SOC Analyst"]
```

## Data flow, end to end

1. **Attack** — Kali runs a password spray against DC01 over SMB.
2. **Collection** — DC01's Security Event Log (4625s) is shipped to Splunk by the Universal Forwarder on port 9997. Sysmon adds richer process/network telemetry.
3. **Detection** — a scheduled SPL search counts distinct targeted accounts per source IP and fires when the spray threshold is crossed.
4. **Bridge** — `triage_live.py` calls Splunk's REST API (`/services/search/jobs`, `exec_mode=oneshot`) to pull the live detection as JSON.
5. **Triage** — the result is injected into a grounded prompt and sent to a local LLM over Ollama's REST API (`:11434`).
6. **Review** — the model returns a structured verdict; a human analyst reviews and overrides as needed.

## Key design decisions

| Decision | Why |
|---|---|
| **Local LLM (Ollama), not a cloud API** | Free, private (lab data never leaves the machine), no API keys to leak |
| **`oneshot` REST search** | Synchronous — one HTTP call returns results, no job-polling loop |
| **Ground the model, don't trust its recall** | The model hallucinated a core event-code fact; all facts are now supplied |
| **Rule-based prompt** | A small model needs explicit rules to keep attribution/severity/response separate |
| **Secrets via environment variables** | Password never touches source control |
| **Human-in-the-loop** | The honest 2026 answer: AI accelerates triage, it doesn't replace the analyst |

## Network (lab)

| Host | Role | Key ports |
|---|---|---|
| DC01 | Domain Controller | 445 (SMB), 389 (LDAP) |
| Splunk | SIEM | 8000 (UI), 8089 (REST), 9997 (forwarder receiver) |
| Kali | Attacker | — |
| Ollama | Local LLM runtime | 11434 (REST) |
