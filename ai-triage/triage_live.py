#!/usr/bin/env python3
"""
triage_live.py — AI-Augmented SOC triage bridge.

Pulls live detections from Splunk's REST API, then sends each one to a
locally-hosted LLM (via Ollama) for Tier-1 triage. The model returns a
structured verdict: VERDICT / CONFIDENCE / SEVERITY / REASONING / ACTION.

Design principles:
  - The LLM is GROUNDED in facts pulled from Splunk. It is never asked to
    recall security facts from memory (see evaluation/ai-failures.md for why).
  - The prompt enforces explicit, numbered rules so a small model cannot
    conflate attribution with severity.
  - Secrets come from environment variables, never hardcoded.

Usage:
    export SPLUNK_PASS='your-splunk-admin-password'
    python3 triage_live.py
"""

import os
import ssl
import json
import base64
import urllib.request
import urllib.parse

# === CONFIG (secrets via environment variables) ===
SPLUNK_URL  = os.getenv("SPLUNK_URL", "https://127.0.0.1:8089")
SPLUNK_USER = os.getenv("SPLUNK_USER", "admin")
SPLUNK_PASS = os.getenv("SPLUNK_PASS")        # never hardcode a password
OLLAMA_URL  = os.getenv("OLLAMA_URL", "http://localhost:11434/api/generate")
MODEL       = os.getenv("OLLAMA_MODEL", "llama3.2:3b")

if not SPLUNK_PASS:
    raise SystemExit("[!] Set SPLUNK_PASS in your environment first:  export SPLUNK_PASS='...'")

# Asset inventory — ground-truth context so the LLM understands the hosts
# it is reasoning about. (Lab IPs; swap for your own.)
KNOWN_ASSETS = {
    "10.0.0.10": "Splunk server (Ubuntu) - internal infrastructure",
    "10.0.0.20": "DC01 - Domain Controller, Windows Server 2022",
    "10.0.0.30": "Kali Linux - penetration testing workstation (lab)",
}

# === STEP 1: Ask Splunk for current password-spray detections ===
spl = '''search index=windows EventCode=4625 host=DC01 earliest=-60m
| stats values(Account_Name) as all_names by src
| eval accounts=mvfilter(all_names!="-")
| eval users_hit=mvcount(accounts)
| where users_hit > 3'''

# Splunk ships with a self-signed cert in a lab. In production, verify it.
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

auth = base64.b64encode(f"{SPLUNK_USER}:{SPLUNK_PASS}".encode()).decode()

# exec_mode=oneshot runs the search synchronously and returns results in one call
data = urllib.parse.urlencode({
    "search": spl,
    "exec_mode": "oneshot",
    "output_mode": "json",
}).encode()

req = urllib.request.Request(
    f"{SPLUNK_URL}/services/search/jobs",
    data=data,
    headers={"Authorization": f"Basic {auth}"},
)

print("[*] Querying Splunk for live detections...")
with urllib.request.urlopen(req, context=ctx) as r:
    splunk_result = json.loads(r.read())

results = splunk_result.get("results", [])
if not results:
    print("[+] No active detections. All clear.")
    raise SystemExit(0)

print(f"[!] {len(results)} detection(s) found. Sending to AI...\n")

# === STEP 2: For the detection, build the alert context and triage ===
row = results[0]
src = row.get("src", "unknown")
accounts = row.get("accounts", "")
users_hit = row.get("users_hit", "0")
asset_context = KNOWN_ASSETS.get(src, "UNKNOWN host - not in asset inventory")

prompt = f"""You are a Tier-1 SOC analyst at a real company. Triage the alert below.

CRITICAL RULES (apply in strict order, do not skip):
1. A True Positive ALWAYS requires action. "No action" is never acceptable for a True Positive.
2. Assume breach first, verify authorization second. Even if the source appears to be a known
   pentesting host, you MUST treat the activity as hostile until the pentest team confirms this
   specific test in writing.
3. Severity reflects potential impact on the target, NOT whether the source is "friendly."
   A spray against a Domain Controller is ALWAYS Critical because DC compromise = full domain takeover.
4. A pentesting workstation attacking a Domain Controller = True Positive, Critical. No exceptions.
5. Use ONLY the facts provided. Do not invent details.

Respond in EXACTLY this format:
VERDICT: (True Positive / False Positive / Benign True Positive)
CONFIDENCE: (High / Medium / Low)
SEVERITY: (Critical / High / Medium / Low)
REASONING: (2-3 sentences focused on attack technique and impact, NOT on whether it's authorized)
RECOMMENDED ACTION: (Must include: (a) immediate containment step, (b) verification step, (c) notification step. Never "None.")

ALERT FACTS:
- Detection: Password Spray - DC01 SMB
- Event: 4625 (Windows FAILED logon)
- Target host: DC01
- Accounts targeted: {accounts}
- Source IP: {src}
- Source context: {asset_context}
- Activity: {users_hit} distinct accounts failed within 60 minutes
"""

payload = json.dumps({"model": MODEL, "prompt": prompt, "stream": False}).encode()
ai_req = urllib.request.Request(
    OLLAMA_URL, data=payload, headers={"Content-Type": "application/json"}
)
with urllib.request.urlopen(ai_req) as r:
    ai = json.loads(r.read())

print(f"===== AI TRIAGE REPORT (src={src}) =====\n")
print(ai["response"])
