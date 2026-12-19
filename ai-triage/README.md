# 🧠 AI Triage Bridge

This is the "brain" of the pipeline — the layer that takes a Splunk alert and produces a Tier-1 analyst's triage verdict using a **locally-hosted, free, open-weight LLM**.

## Files

| File | What it does |
|---|---|
| `triage.py` | Standalone demo — sends one hardcoded alert to the LLM. Use it to verify your Ollama setup before anything else. |
| `triage_live.py` | The real bridge — pulls live detections from Splunk's REST API (`:8089`) and triages each one. |

## Setup

```bash
# 1. Install Ollama (https://ollama.com) and pull a model
ollama pull llama3.2:3b

# 2. Verify the AI layer in isolation
python3 triage.py

# 3. Run the live pipeline (reads your Splunk password from the environment)
export SPLUNK_PASS='your-splunk-admin-password'
export SPLUNK_URL='https://YOUR_SPLUNK_IP:8089'
python3 triage_live.py
```

## 🔑 Why `llama3.2:3b`?

The lab runs on a MacBook Air with limited RAM. The 3B-parameter model fits comfortably and responds fast. A larger model (e.g. `llama3.1:8b`) reasons noticeably better — but part of this project's *point* is to show what happens at the small end, where the model's limitations are most visible. See [`../evaluation/ai-failures.md`](../evaluation/ai-failures.md).

## 🔒 Security note

The password is **never** hardcoded. `triage_live.py` reads `SPLUNK_PASS` from the environment and refuses to run without it. In production you'd go further — a dedicated service account with least-privilege, a secrets manager, and a properly verified TLS certificate instead of the lab's self-signed cert.

## 🧩 Design principle: ground, don't trust

The LLM is **never** asked to recall security facts from memory — it hallucinated that Event ID 4625 means a *successful* logon when asked cold (it's a *failed* logon). Every fact the model reasons about (`event_code`, `accounts`, `src`, asset context) is supplied in the prompt. The model's job is reasoning over given facts, not being a security encyclopedia.
