# The Triage Code — Explained Line by Line

This walks through `triage_live.py` so you understand exactly how a Splunk alert becomes an AI triage verdict. No prior Python or API knowledge assumed. Only the standard library is used — no packages to install.

---

## The big picture

```
Splunk REST API  ──►  Python parses the JSON  ──►  builds a prompt  ──►  Ollama (LLM)  ──►  prints the verdict
   (port 8089)                                      (grounded facts)      (port 11434)
```

Two HTTP calls total: one **to Splunk** to get the detection, one **to Ollama** to triage it.

---

## Part 1 — Configuration & secrets

```python
SPLUNK_PASS = os.getenv("SPLUNK_PASS")
if not SPLUNK_PASS:
    raise SystemExit("[!] Set SPLUNK_PASS in your environment first")
```

- `os.getenv("SPLUNK_PASS")` reads the password from an **environment variable** instead of hardcoding it. This is the #1 rule of not leaking secrets into source control — the password never appears in the file, so it can never be pushed to GitHub.
- `raise SystemExit(...)` stops the program with a clear message if the variable isn't set.

```python
KNOWN_ASSETS = {
    "10.0.0.20": "DC01 - Domain Controller, Windows Server 2022",
    "10.0.0.30": "Kali Linux - penetration testing workstation (lab)",
}
```

- A Python **dictionary** = a lookup table mapping an IP to a description. This is the **asset inventory** — ground-truth context so the LLM knows what each host *is*. Without it, the model can't reason about whether an attack is significant.

---

## Part 2 — Asking Splunk (the REST API call)

Splunk's web UI is just a front end over its **REST API** on port **8089**. Anything you can search in the UI, you can request programmatically.

```python
spl = '''search index=windows EventCode=4625 host=DC01 earliest=-60m
| stats values(Account_Name) as all_names by src
| eval accounts=mvfilter(all_names!="-")
| eval users_hit=mvcount(accounts)
| where users_hit > 3'''
```

- The exact same SPL detection from the Splunk UI, stored as a Python string. (Note the leading `search` keyword — the REST API requires it; the UI adds it implicitly.)

```python
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
```

- Splunk ships with a **self-signed TLS certificate** in a lab. Python would normally reject it. These three lines tell Python "don't verify the cert." **Lab only** — in production you'd install a real cert and verify it.

```python
auth = base64.b64encode(f"{SPLUNK_USER}:{SPLUNK_PASS}".encode()).decode()
```

- **HTTP Basic Authentication.** The username and password are joined with a colon (`admin:password`), **Base64-encoded**, and sent in an `Authorization: Basic ...` header. Base64 is *encoding, not encryption* — which is exactly why the connection must be HTTPS.

```python
data = urllib.parse.urlencode({
    "search": spl,
    "exec_mode": "oneshot",
    "output_mode": "json",
}).encode()
```

- The parameters we POST to Splunk:
  - `search` = our SPL query
  - `exec_mode=oneshot` = **run it synchronously and return results in one call.** (Splunk's normal mode is: create a job, poll it, then fetch results — three round trips. `oneshot` does it in one.)
  - `output_mode=json` = give us JSON back instead of XML
- `urlencode(...)` formats them as `key=value&key=value`; `.encode()` turns the string into bytes for the HTTP body.

```python
req = urllib.request.Request(
    f"{SPLUNK_URL}/services/search/jobs",
    data=data,
    headers={"Authorization": f"Basic {auth}"},
)
with urllib.request.urlopen(req, context=ctx) as r:
    splunk_result = json.loads(r.read())
```

- `/services/search/jobs` is Splunk's search endpoint.
- Passing `data=` makes it a **POST** request.
- `urlopen(...)` sends it; `json.loads(r.read())` parses the JSON response into a Python dictionary.

```python
results = splunk_result.get("results", [])
if not results:
    print("[+] No active detections. All clear.")
    raise SystemExit(0)
```

- Splunk returns a `results` list. **Empty list = no detections = nothing to triage**, so we exit cleanly. This is the "all clear" path.

---

## Part 3 — Building the grounded prompt

```python
for i, row in enumerate(results, 1):
    src = row.get("src", "unknown")
    accounts, count = normalize_accounts(row.get("accounts", ""))
    facts = {
        "src": src,
        "accounts": accounts,
        "users_hit": row.get("users_hit", str(count)),
        "asset_context": KNOWN_ASSETS.get(src, "UNKNOWN host - not in asset inventory"),
    }
```

- The script **loops over every detection**, not just the first — if two different IPs are spraying, both get triaged.
- `normalize_accounts()` handles the fact that Splunk may return the account list as a JSON array or a newline string, and **caps it** (`MAX_ACCOUNTS`) so a huge list can't bloat the prompt.
- Look the source IP up in `KNOWN_ASSETS` to get its description. `.get(src, default)` returns the default if the IP isn't in the inventory — so an unknown attacker IP is flagged as `UNKNOWN host`, which is itself useful signal.

```python
prompt = f"""You are a Tier-1 SOC analyst...
CRITICAL RULES (apply in strict order, do not skip):
1. A True Positive ALWAYS requires action...
...
ALERT FACTS:
- Source IP: {src}
- Source context: {asset_context}
- Activity: {users_hit} distinct accounts failed within 60 minutes
"""
```

- An **f-string** (`f"""..."""`) lets us drop the live values (`{src}`, `{asset_context}`, `{users_hit}`) straight into the text.
- **This is the heart of the project.** Two design principles are baked in:
  1. **Ground, don't trust** — every fact the model needs is *in the prompt*. It's never asked to recall security facts from memory (which it gets wrong).
  2. **Rule-based constraints** — the numbered CRITICAL RULES force a small model to keep *attribution*, *severity*, and *response* as separate decisions. Without them it collapses into contradictions like "True Positive, no action" (see [`../evaluation/ai-failures.md`](../evaluation/ai-failures.md)).

---

## Part 4 — Asking the LLM (Ollama)

```python
payload = json.dumps({"model": MODEL, "prompt": prompt, "stream": False}).encode()
ai_req = urllib.request.Request(
    OLLAMA_URL, data=payload, headers={"Content-Type": "application/json"}
)
with urllib.request.urlopen(ai_req) as r:
    ai = json.loads(r.read())
print(ai["response"])
```

- **Ollama** runs the LLM locally and exposes its own REST API at `http://localhost:11434/api/generate`.
- We POST a JSON body:
  - `model` = which model to use (`llama3.2:3b`)
  - `prompt` = the grounded prompt we built
  - `stream: False` = return the whole answer at once (not token-by-token)
- `json.loads(r.read())` parses the reply; `ai["response"]` is the model's text — the triage verdict we print.

---

## Timeouts and error handling

Every `urlopen` call passes `timeout=HTTP_TIMEOUT`, so a hung Splunk or Ollama call fails with an
error instead of blocking the script forever. The Splunk call and each triage call are wrapped in
`try/except`: if Splunk is down the script exits with a clear message, and if the model fails on
one detection it logs it and moves on to the next instead of crashing the whole run.

## Why only the standard library?

`urllib`, `json`, `ssl`, `base64`, `os` all ship with Python. No `pip install` needed. For a security tool that's a feature: fewer third-party dependencies = smaller supply-chain attack surface. (Supply-chain attacks via poisoned packages are a top 2026 threat — so a SOC tool that needs zero external packages is a deliberate choice, not a limitation.)

---

## How the two scripts differ

| | `triage.py` | `triage_live.py` |
|---|---|---|
| Alert source | One hardcoded sample | Pulled live from Splunk's REST API |
| Needs Splunk running? | No | Yes |
| Purpose | Verify the AI layer in isolation | The real pipeline |

Start with `triage.py` to confirm Ollama works, then move to `triage_live.py` for the real thing.
