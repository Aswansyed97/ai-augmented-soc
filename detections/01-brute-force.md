# Detection: Brute Force

| | |
|---|---|
| **MITRE ATT&CK** | [T1110.001 — Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) |
| **Tactic** | Credential Access |
| **Data source** | Windows Security Event Log (`EventCode=4625`) |
| **Target** | DC01 (Domain Controller) |

## What the attack is

Classic brute force hammers **many passwords against a single account** in a short time. It is loud and trips account-lockout policies quickly — which is exactly why attackers often prefer password spraying (see [02-password-spray.md](02-password-spray.md)). It remains worth detecting because it is still common from unsophisticated actors and automated bots.

## Detection logic (SPL)

```spl
index=windows EventCode=4625 host=DC01 earliest=-15m
| stats count as failures by Account_Name, src
| where failures > 5
```

| Clause | What it does |
|---|---|
| `EventCode=4625` | Failed logon events |
| `stats count as failures by Account_Name, src` | Count failures per account per source IP |
| `where failures > 5` | Fire when one account is hit more than 5 times from one source |

## Brute force vs. password spray — the key difference

| | Brute Force | Password Spray |
|---|---|---|
| Pattern | Many passwords → **one** account | One password → **many** accounts |
| Fingerprint | High `failures` for **one** `Account_Name` | High **distinct** `Account_Name` count per `src` |
| Lockout risk | High (trips lockout fast) | Low (that's the point) |
| Detection pivot | `count by Account_Name` | `dc(Account_Name) by src` |

Understanding *why* the two detections count different things is the detection-engineering lesson here.
