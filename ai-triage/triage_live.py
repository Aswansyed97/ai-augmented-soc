#!/usr/bin/env python3
"""
triage_live.py - AI-Augmented SOC triage bridge.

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
SPLUNK_URL   = os.getenv("SPLUNK_URL", "https://127.0.0.1:8089")
SPLUNK_USER  = os.getenv("SPLUNK_USER", "admin")
SPLUNK_PASS  = os.getenv("SPLUNK_PASS")          # never hardcode a password
OLLAMA_URL   = os.getenv("OLLAMA_URL", "http://localhost:11434/api/generate")
MODEL        = os.getenv("OLLAMA_MODEL", "llama3.2:3b")
HTTP_TIMEOUT = int(os.getenv("HTTP_TIMEOUT", "120"))  # seconds; stops a hung call blocking forever
MAX_LIST     = 20                                      # cap any multivalue list (accounts, groups, services) sent to the model

if not SPLUNK_PASS:
    raise SystemExit("[!] Set SPLUNK_PASS in your environment first:  export SPLUNK_PASS='...'")

# Asset inventory - ground-truth context so the LLM understands the hosts
# it is reasoning about. (Lab IPs; swap for your own.)
KNOWN_ASSETS = {
    "192.168.56.10": "Splunk server (Ubuntu) - internal infrastructure",
    "192.168.56.20": "DC01 - Domain Controller, Windows Server 2022",
    "192.168.56.50": "Kali Linux - penetration testing workstation (lab)",
}

# ============================================================
# DETECTIONS - each one has an SPL query and a prompt builder
# ============================================================

DETECTIONS = [
    {
        "name": "Password Spray",
        "spl": '''search index=windows EventCode=4625 host=DC01 earliest=-60m
| stats values(Account_Name) as all_names by src
| eval accounts=mvfilter(all_names!="-")
| eval users_hit=mvcount(accounts)
| where users_hit > 3''',
        "prompt_builder": "build_password_spray_prompt",
    },
    {
        "name": "AD Enumeration (BloodHound)",
        "spl": '''search index=windows EventCode=4799 host=DC01 earliest=-60m
| stats count dc(Group_Name) as unique_groups values(Group_Name) as groups_hit by Account_Name
| where count >= 5''',
        "prompt_builder": "build_bloodhound_prompt",
    },
    {
        "name": "Kerberoasting (RC4 TGS Request)",
        "spl": '''search index=windows EventCode=4769 host=DC01 Ticket_Encryption_Type=0x17 earliest=-60m
| where Service_Name != "krbtgt" AND NOT match(Service_Name, "\\$")
| stats count dc(Service_Name) as unique_services values(Service_Name) as services_targeted by Account_Name
| where count >= 1''',
        "prompt_builder": "build_kerberoast_prompt",
    },
]


def run_splunk_search(spl):
    """Run an SPL search via the REST API and return the results list."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # lab self-signed cert; verify in production
    auth = base64.b64encode(f"{SPLUNK_USER}:{SPLUNK_PASS}".encode()).decode()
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
    with urllib.request.urlopen(req, context=ctx, timeout=HTTP_TIMEOUT) as r:
        return json.loads(r.read()).get("results", [])


def build_password_spray_prompt(facts):
    """Build the grounded, rule-based triage prompt for a password spray alert."""
    return f"""You are a Tier-1 SOC analyst at a real company. Triage the alert below.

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
- Accounts targeted: {facts['accounts']}
- Source IP: {facts['src']}
- Source context: {facts['asset_context']}
- Activity: {facts['users_hit']} distinct accounts failed within 60 minutes
"""


def build_bloodhound_prompt(facts):
    """Build the grounded, rule-based triage prompt for a BloodHound enumeration alert."""
    return f"""You are a Tier-1 SOC analyst at a real company. Triage the alert below.

CRITICAL RULES (apply in strict order, do not skip):
1. A True Positive ALWAYS requires action. "No action" is never acceptable for a True Positive.
2. Mass group enumeration (querying 5+ security groups in minutes) is a hallmark of attacker
   reconnaissance tools like BloodHound/SharpHound. It is NOT normal admin behavior.
3. Severity is ALWAYS High or Critical for AD enumeration because the attacker is mapping paths
   to Domain Admin. If they find one, they will escalate privileges and own the entire domain.
4. Even if the account appears to be a regular user, the account is likely COMPROMISED and being
   used by an attacker. Regular users do not enumerate security groups programmatically.
5. MITRE ATT&CK technique: T1087.002 (Account Discovery: Domain Account).
6. Use ONLY the facts provided. Do not invent details.

Respond in EXACTLY this format:
VERDICT: (True Positive / False Positive / Benign True Positive)
CONFIDENCE: (High / Medium / Low)
SEVERITY: (Critical / High / Medium / Low)
REASONING: (2-3 sentences focused on what the attacker is doing and why it matters)
RECOMMENDED ACTION: (Must include: (a) immediate containment step, (b) investigation step, (c) notification step. Never "None.")

ALERT FACTS:
- Detection: AD Enumeration - Possible BloodHound/SharpHound
- Event: 4799 (Security-enabled group membership enumeration)
- Target host: DC01 (Domain Controller)
- Account performing enumeration: {facts['account']}
- Total enumeration events: {facts['count']}
- Unique groups queried: {facts['unique_groups']}
- Groups hit: {facts['groups_hit']}
- Activity: Single account queried {facts['unique_groups']} distinct security groups in rapid succession
"""


def build_kerberoast_prompt(facts):
    """Build the grounded, rule-based triage prompt for a Kerberoasting alert."""
    return f"""You are a Tier-1 SOC analyst at a real company. Triage the alert below.

CRITICAL RULES (apply in strict order, do not skip):
1. A True Positive ALWAYS requires action. "No action" is never acceptable for a True Positive.
2. Any TGS request using RC4 encryption (0x17) in a modern domain is suspicious by default.
   Normal service ticket requests use AES-256 (0x12) on Server 2012+. RC4 downgrades happen
   when an attacker's tool (Rubeus, Impacket, etc.) explicitly requests the weak cipher to
   crack the ticket offline.
3. Severity is ALWAYS High or Critical for Kerberoasting because a cracked service ticket gives
   the attacker the service account's password. Service accounts often have elevated privileges
   (database access, backup operator, sometimes Domain Admin).
4. The requesting account is likely COMPROMISED. Regular users do not request RC4-encrypted
   service tickets manually. This is an attacker using stolen credentials.
5. MITRE ATT&CK technique: T1558.003 (Steal or Forge Kerberos Tickets: Kerberoasting).
6. Use ONLY the facts provided. Do not invent details.

Respond in EXACTLY this format:
VERDICT: (True Positive / False Positive / Benign True Positive)
CONFIDENCE: (High / Medium / Low)
SEVERITY: (Critical / High / Medium / Low)
REASONING: (2-3 sentences focused on what the attacker is doing and why RC4 downgrade matters)
RECOMMENDED ACTION: (Must include: (a) immediate containment step, (b) investigation step, (c) notification step. Never "None.")

ALERT FACTS:
- Detection: Kerberoasting - RC4 TGS Request
- Event: 4769 (Kerberos Service Ticket Request) with RC4 encryption (0x17)
- Target host: DC01 (Domain Controller)
- Account requesting tickets: {facts['account']}
- Total RC4 TGS requests: {facts['count']}
- Unique services targeted: {facts['unique_services']}
- Services hit: {facts['services_targeted']}
- Activity: Account requested {facts['count']} service ticket(s) using RC4 encryption instead of AES-256
"""


def triage(prompt):
    """Send one alert to the local LLM and return its text verdict."""
    payload = json.dumps({
        "model": MODEL,
        "prompt": prompt,
        "stream": False,
    }).encode()
    req = urllib.request.Request(
        OLLAMA_URL, data=payload, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as r:
        return json.loads(r.read())["response"]


def normalize_accounts(raw):
    """Splunk may return a multivalue field as a list or a newline string. Normalize + cap it."""
    if isinstance(raw, list):
        acct_list = raw
    else:
        acct_list = [a for a in str(raw).split("\n") if a]
    shown = acct_list[:MAX_LIST]
    extra = len(acct_list) - len(shown)
    text = ", ".join(shown) + (f" (+{extra} more)" if extra > 0 else "")
    return text, len(acct_list)


def normalize_groups(raw):
    """Normalize a multivalue field (group names, service names) from Splunk.
    Caps at MAX_LIST so a large enumeration can't blow up the prompt context."""
    if isinstance(raw, list):
        items = raw
    else:
        items = [g for g in str(raw).split("\n") if g]
    shown = items[:MAX_LIST]
    extra = len(items) - len(shown)
    return ", ".join(shown) + (f" (+{extra} more)" if extra > 0 else "")


# Map detection names to their prompt builder functions
PROMPT_BUILDERS = {
    "build_password_spray_prompt": build_password_spray_prompt,
    "build_bloodhound_prompt": build_bloodhound_prompt,
    "build_kerberoast_prompt": build_kerberoast_prompt,
}


def main():
    total_detections = 0

    for detection in DETECTIONS:
        name = detection["name"]
        print(f"[*] Checking: {name}...")

        try:
            results = run_splunk_search(detection["spl"])
        except Exception as e:
            print(f"[!] Splunk query failed for {name}: {e}\n")
            continue

        if not results:
            print(f"[+] {name}: No active detections.\n")
            continue

        print(f"[!] {name}: {len(results)} detection(s) found. Triaging...\n")
        builder = PROMPT_BUILDERS[detection["prompt_builder"]]

        for i, row in enumerate(results, 1):
            total_detections += 1

            # Build facts based on detection type
            if detection["prompt_builder"] == "build_password_spray_prompt":
                src = row.get("src", "unknown")
                accounts, count = normalize_accounts(row.get("accounts", ""))
                facts = {
                    "src": src,
                    "accounts": accounts,
                    "users_hit": row.get("users_hit", str(count)),
                    "asset_context": KNOWN_ASSETS.get(src, "UNKNOWN host - not in asset inventory"),
                }
            elif detection["prompt_builder"] == "build_bloodhound_prompt":
                facts = {
                    "account": row.get("Account_Name", "unknown"),
                    "count": row.get("count", "0"),
                    "unique_groups": row.get("unique_groups", "0"),
                    "groups_hit": normalize_groups(row.get("groups_hit", "")),
                }
            elif detection["prompt_builder"] == "build_kerberoast_prompt":
                facts = {
                    "account": row.get("Account_Name", "unknown"),
                    "count": row.get("count", "0"),
                    "unique_services": row.get("unique_services", "0"),
                    "services_targeted": normalize_groups(row.get("services_targeted", "")),
                }

            try:
                prompt = builder(facts)
                verdict = triage(prompt)
            except Exception as e:
                print(f"[!] AI triage failed for {name} #{i}: {e}\n")
                continue

            label = facts.get("src", facts.get("account", "unknown"))
            print(f"===== AI TRIAGE REPORT: {name} #{i} ({label}) =====\n")
            print(verdict)
            print("\n" + "=" * 55 + "\n")

    if total_detections == 0:
        print("[+] All clear - no active detections across all checks.")


if __name__ == "__main__":
    main()
