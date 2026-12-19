# Detection: Password Spraying

| | |
|---|---|
| **MITRE ATT&CK** | [T1110.003 — Brute Force: Password Spraying](https://attack.mitre.org/techniques/T1110/003/) |
| **Tactic** | Credential Access |
| **Data source** | Windows Security Event Log (`EventCode=4625`) via Splunk Universal Forwarder |
| **Target** | DC01 (Domain Controller) |

## What the attack is

A password spray tries **one password against many accounts**, the inverse of a classic brute force. By spreading attempts across many users, the attacker stays under per-account lockout thresholds (e.g. "5 failed attempts locks the account") while still getting many chances to find a weak password. It is a top initial-access technique precisely because it is quiet.

## Execution (from Kali)

```bash
nxc smb 192.168.x.x -u users.txt -p 'Fall2026!' --continue-on-success
```

| Flag | Purpose |
|---|---|
| `nxc` | **NetExec** — the modern successor to CrackMapExec; an AD attack multitool |
| `smb` | Target the SMB protocol module (port 445) |
| `<target>` | The Domain Controller's IP |
| `-u users.txt` | File of usernames, one per line |
| `-p 'Fall2026!'` | A single password sprayed across every username |
| `--continue-on-success` | Keep testing remaining accounts after a hit, to map full access |

![Password spray attack](../screenshots/01-password-spray-attack.png)

## Detection logic (SPL)

```spl
index=windows EventCode=4625 host=DC01 earliest=-60m
| stats values(Account_Name) as all_names by src
| eval accounts=mvfilter(all_names!="-")
| eval users_hit=mvcount(accounts)
| where users_hit > 3
```

> 📘 New to SPL? Every command below is explained from scratch in [reference/splunk-spl-explained.md](../reference/splunk-spl-explained.md).

### Line-by-line

| Clause | What it does |
|---|---|
| `index=windows` | Search only the Windows event index (scoped and fast) |
| `EventCode=4625` | Windows Security event for a **failed logon** (4624 = success) |
| `host=DC01` | Only events from the Domain Controller |
| `earliest=-60m` | Rolling 60-minute window |
| `stats values(Account_Name) as all_names by src` | Collect the distinct account names seen per source IP |
| `eval accounts=mvfilter(all_names!="-")` | Strip the blank `-` subject value (see gotcha below) |
| `eval users_hit=mvcount(accounts)` | Count how many distinct real accounts were targeted |
| `where users_hit > 3` | Fire only when a single IP hit more than 3 accounts — the spray signature |

![Detection result](../screenshots/02-detection-result.png)

### ⚠️ Field-extraction gotcha (worth knowing)

Each Windows 4625 event carries a **multi-valued `Account_Name`** field: the *subject* (often `-` for network logons) **and** the *targeted account*. A naive filter like `Account_Name!="-"` at the search stage drops **every** event, because every event contains a `-`. The fix is to filter the multi-value **after** `stats`, using `mvfilter()`.

![Field diagnostic](../screenshots/03-field-diagnostic.png)

## Operationalizing — scheduled alert

The search is saved as a scheduled alert so it runs continuously, not just on demand.

| Setting | Value |
|---|---|
| Schedule | Cron `*/5 * * * *` (every 5 minutes) |
| Time range | Last 60 minutes |
| Trigger | Number of Results > 0 |
| Severity | High |
| Action | Add to Triggered Alerts |

![Alert configuration](../screenshots/04-alert-config.png)

### Tuning — throttling to prevent alert fatigue

A rolling 60-minute window checked every 5 minutes means one spray fires the alert ~12 times. Real SOCs **throttle**: suppress repeat triggers so one source = one alert per window. This is an L2-level concern — detection without tuning just moves the noise around.

![Alert throttle](../screenshots/05-alert-throttle.png)

![Alert live](../screenshots/06-alert-live.png)

![Trigger history](../screenshots/07-trigger-history.png)

## Mitigations (blue-team recommendations)

- Enforce strong password policy + ban common seasonal passwords (`Fall2026!` etc.)
- Enable account lockout with smart lockout (Azure AD / modern AD)
- Require MFA on all accounts, especially privileged ones
- Alert on distinct-account failures per source (this detection)
- Restrict SMB exposure of Domain Controllers
