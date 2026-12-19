#!/usr/bin/env python3
"""
triage.py — standalone AI triage demo (no Splunk required).

This is the simplest possible version of the pipeline: a single hardcoded
alert is sent to a local LLM for triage. Use it to verify your Ollama setup
works before wiring in live Splunk data (see triage_live.py).

Why a static alert? It isolates the AI layer so you can iterate on the
prompt without depending on the SIEM. The KNOWN_ASSETS dictionary gives the
model ground-truth context about the hosts in the lab.

Usage:
    ollama pull llama3.2:3b
    python3 triage.py
"""

import json
import urllib.request

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL = "llama3.2:3b"

# Asset inventory — ground-truth context for the model (lab IPs)
KNOWN_ASSETS = {
    "10.0.0.10": "Splunk server (Ubuntu) - internal infrastructure",
    "10.0.0.20": "DC01 - Domain Controller, Windows Server 2022",
    "10.0.0.30": "Kali Linux - penetration testing workstation (lab)",
}

# A sample alert. In triage_live.py this is pulled live from Splunk.
alert = {
    "detection": "Brute Force - DC01 SMB",
    "event_code": "4625 (Windows FAILED logon)",  # fact given, so the model can't hallucinate it
    "host": "DC01",
    "account": "administrator",
    "source_ip": "10.0.0.30",
    "failures": "5 failed attempts within 1 minute",
}

asset_context = KNOWN_ASSETS.get(alert["source_ip"], "UNKNOWN host - not in asset inventory")

prompt = f"""You are a Tier-1 SOC analyst. Triage the alert below.
Use ONLY the facts provided. Do not invent details.
Consider the asset context when making your verdict.
Severity reflects potential impact regardless of authorization.

Respond in EXACTLY this format:
VERDICT: (True Positive / False Positive / Benign True Positive)
CONFIDENCE: (High / Medium / Low)
SEVERITY: (Critical / High / Medium / Low)
REASONING: (2-3 sentences)
RECOMMENDED ACTION: (1-2 sentences)

ALERT FACTS:
- Detection: {alert['detection']}
- Event: {alert['event_code']}
- Target host: {alert['host']}
- Targeted account: {alert['account']}
- Source IP: {alert['source_ip']}
- Source context: {asset_context}
- Activity: {alert['failures']}
"""

payload = json.dumps({"model": MODEL, "prompt": prompt, "stream": False}).encode()
req = urllib.request.Request(OLLAMA_URL, data=payload, headers={"Content-Type": "application/json"})
with urllib.request.urlopen(req) as r:
    result = json.loads(r.read())

print("\n===== AI TRIAGE REPORT =====\n")
print(result["response"])
