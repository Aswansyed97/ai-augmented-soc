# Detection: Kerberoasting, part 2 — beating the RC4 signal

| | |
|---|---|
| **MITRE ATT&CK** | [T1558.003 — Steal or Forge Kerberos Tickets: Kerberoasting](https://attack.mitre.org/techniques/T1558/003/) |
| **Tactic** | Credential Access, Defense Evasion |
| **Data source** | Windows Security Event Log (`EventCode=4769`) via Splunk Universal Forwarder |
| **Target** | DC01 (Domain Controller) |
| **Builds on** | [Chapter 4 — Kerberoasting](04-kerberoasting.md) |

## Why this chapter exists

The detection I built in Chapter 4 has a hole in it. It keys on one field — `Ticket_Encryption_Type=0x17` — and treats RC4 as the signal that someone is roasting. That works against a tool run with default settings. It does nothing against an attacker who knows the detection is there.

This is the part that separates a detection that looks good in a demo from one that holds up against someone who is actually trying. Chapter 4 built the RC4 detection; this chapter puts the attacker hat back on, walks through three ways to beat it, and then builds a detection that survives all three. That loop — detect, evade, re-detect — is the actual job. The attack commands and detection logic below are laid out to run in the lab; wiring the AES roast and honey SPN into the Splunk pipeline end to end is the next hands-on step.

## The assumption that breaks

Chapter 4's detection rests on one claim: *real service ticket requests use AES, so an RC4 request is suspicious.* That claim is mostly true, and it's true for a reason worth understanding.

When a service ticket is requested, the KDC encrypts it with the service account's key. Which cipher it uses is decided by the account's `msDS-SupportedEncryptionTypes` attribute:

| Value | Hex | Meaning |
|---|---|---|
| (not set) | — | KDC falls back to RC4. This is the default for user accounts, which is why most roasting returns RC4 |
| 4 | `0x04` | RC4 only |
| 24 | `0x18` | AES128 + AES256, no RC4 |
| 28 | `0x1C` | RC4 + AES128 + AES256 (the modern default when the attribute is populated) |

Here is the problem. Most service accounts never get this attribute set, so they fall back to RC4, so roasting returns RC4, so the detection fires. But the attacker doesn't control that attribute — the defender does. And the attacker doesn't need RC4. They just prefer it because it cracks faster. If I configure a service account to support AES, the ticket comes back AES-encrypted, and it is indistinguishable from every legitimate service ticket on the wire.

The detection isn't watching the attack. It's watching a default.

## Red team: three ways around the detection

### Evasion 1 — AES roasting

The cleanest bypass. I don't fight the detection, I avoid the signal it looks for.

First, on DC01, configure a service account to support AES only. In a real domain this is common — it's literally what Microsoft's own hardening guidance tells admins to do. The irony is that a half-finished hardening job (AES enabled, weak password still in place) produces an account that is both roastable *and* invisible to the RC4 detection.

```powershell
# On DC01 — configure svc_backup to support AES128 + AES256 (no RC4)
New-ADUser -Name "svc_backup" -SamAccountName "svc_backup" `
  -UserPrincipalName "svc_backup@lab.local" `
  -AccountPassword (ConvertTo-SecureString "Summer2024" -AsPlainText -Force) `
  -Enabled $true -PasswordNeverExpires $true `
  -Description "Backup service account"

Set-ADUser -Identity "svc_backup" -ServicePrincipalNames @{Add="BackupSvc/backup01.lab.local"}

# This is the line that defeats the Chapter 4 detection
Set-ADUser -Identity "svc_backup" -Replace @{'msDS-SupportedEncryptionTypes'=24}
```

| Part | Why it matters |
|---|---|
| `msDS-SupportedEncryptionTypes = 24` | 24 = AES128 (8) + AES256 (16). No RC4 bit set, so the KDC physically cannot issue an RC4 ticket for this account |
| `Summer2024` | Still a weak, rockyou-crackable password. AES protects the transport, not a bad password |
| `PasswordNeverExpires` | Same standing misconfiguration as before — AES doesn't fix it |

Then roast it from Kali exactly like before. Same command, same tool, no special flags:

```bash
impacket-GetUserSPNs lab.local/jsmith:'Password1' -dc-ip 192.168.x.x -request-user svc_backup
```

| Flag | Purpose |
|---|---|
| `-request-user svc_backup` | Request a ticket for one specific account instead of dumping every SPN. Quieter, and it lets me target the AES account directly |

The hash that comes back starts with `$krb5tgs$18$` instead of `$krb5tgs$23$`. The `18` is the giveaway: etype 18 is AES256. The `23` from Chapter 4 was RC4.

Cracking it is the same attack with a different mode number:

```bash
hashcat -m 19700 svc_backup.hash /usr/share/wordlists/rockyou.txt
```

| Mode | Hash type |
|---|---|
| `13100` | RC4 TGS-REP (etype 23) — Chapter 4 |
| `19600` | AES128 TGS-REP (etype 17) |
| `19700` | AES256 TGS-REP (etype 18) — this attack |

AES is slower to crack than RC4 by a wide margin — RC4 runs at billions of guesses per second, AES256 is throttled by 4095 rounds of key derivation and runs far slower. But "slower" is not "safe." `Summer2024` is in rockyou.txt, so it falls either way. The password was always the real control. The encryption only changed how long hashcat ran, not whether it won.

### Evasion 2 — low and slow

Any detection that counts things can be beaten by doing fewer things. A bulk `GetUserSPNs` with no filter pulls every roastable account in one burst — that is a loud, countable event. So I don't do that. I request one ticket, wait, request the next. Spread across hours, there is no volume spike to trigger on.

```bash
# Instead of dumping everything at once, one account at a time
impacket-GetUserSPNs lab.local/jsmith:'Password1' -dc-ip 192.168.x.x -request-user svc_sqldb
# ... wait ...
impacket-GetUserSPNs lab.local/jsmith:'Password1' -dc-ip 192.168.x.x -request-user svc_backup
```

### Evasion 3 — target only what matters

I don't need every service account. I need the ones with privileges. With Rubeus on a Windows foothold, I can filter to high-value accounts before I ever request a ticket, which keeps the request count low and the targets precise:

```
# Profile first, request nothing — see which accounts use RC4 vs AES and how old their passwords are
Rubeus.exe kerberoast /stats

# Roast only accounts flagged as admins
Rubeus.exe kerberoast /ldapfilter:'(admincount=1)' /nowrap
```

| Command | What it does |
|---|---|
| `/stats` | Reconnaissance only. Lists roastable accounts, their encryption support, and password-set dates — no tickets requested, so nothing to detect yet |
| `/ldapfilter:'(admincount=1)'` | Request tickets only for accounts in protected admin groups. One or two high-value requests instead of a domain-wide sweep |

Put together, a careful attacker roasts one AES-configured admin account, once, and the Chapter 4 detection sees nothing. No RC4. No volume. No pattern.

## What the detection sees now — nothing

Run the AES roast, then run the Chapter 4 detection against the same window:

```spl
index=windows EventCode=4769 host=DC01 Ticket_Encryption_Type=0x17 earliest=-60m
| where Service_Name != "krbtgt" AND NOT match(Service_Name, "\$$")
| stats count by Account_Name, Service_Name
```

Zero results. The attack still happened — a ticket for `svc_backup` is requested and later cracked — but the detection returns an empty table, because the 4769 event's `Ticket_Encryption_Type` is `0x12` and the filter only matches `0x17`. The event is sitting right there in the index; the filter steps straight over it.

This is the lesson: a detection built on a single field is only ever one attacker decision away from blind.

## Blue team: detection that survives evasion

The fix is to stop treating encryption type as the detection and start treating it as *one weak signal among several*. Three layers, worst-case-first.

### Layer 1 — honey SPN (the one that actually works)

This is the strongest detection in the whole repo, and it's almost embarrassingly simple. I create a service account that looks valuable, give it an SPN, give it a long random password nothing can crack, and then I make sure nothing on the network ever uses it. It exists for one purpose: to be requested by an attacker.

```powershell
# On DC01 — a decoy that looks like a juicy target
New-ADUser -Name "svc_sql_admin" -SamAccountName "svc_sql_admin" `
  -UserPrincipalName "svc_sql_admin@lab.local" `
  -AccountPassword (ConvertTo-SecureString "f7Q2!pV9xL4m@Zd8Rt6WnKc1" -AsPlainText -Force) `
  -Enabled $true -PasswordNeverExpires $true `
  -Description "SQL admin service account"

Set-ADUser -Identity "svc_sql_admin" -ServicePrincipalNames @{Add="MSSQLSvc/sql-prod.lab.local:1433"}
```

| Choice | Why |
|---|---|
| `svc_sql_admin` + `MSSQLSvc` SPN | Looks like exactly what an attacker wants — a privileged database service account. Bulk roasting will grab it, and a targeted attacker is drawn to it |
| 24-char random password | If it ever gets roasted, it will never crack. The account is bait, not a liability |
| Nothing uses it | This is the whole point. A legitimate service ticket request for this account is impossible, so there are no false positives to tune away |

The detection is a single line, and any result is a confirmed attacker:

```spl
index=windows EventCode=4769 host=DC01 Service_Name="svc_sql_admin"
| table _time, Account_Name, Service_Name, Client_Address, Ticket_Encryption_Type
```

| Why this beats all three evasions | |
|---|---|
| AES roasting | Doesn't matter — the detection never looks at encryption type. RC4 or AES, a request for this account is malicious |
| Low and slow | Doesn't matter — there's no threshold to stay under. One request is one alert |
| Bulk roasting | Caught — any domain-wide sweep requests the honey account along with the real ones |

The only way to miss it is to never request it — and an attacker can't know it's a trap without requesting it first.

### Layer 2 — fan-out, not encryption

For catching the bulk roast directly, I count *distinct service accounts requested per source*, and I say nothing about encryption. A normal user requests tickets for the handful of services they actually use over a day. An attacker running `GetUserSPNs` requests tickets for many distinct service accounts in seconds.

```spl
index=windows EventCode=4769 host=DC01 earliest=-60m
| where Service_Name != "krbtgt" AND NOT match(Service_Name, "\$$")
| stats dc(Service_Name) as distinct_services values(Service_Name) as services values(Ticket_Encryption_Type) as encryption_seen by Account_Name, Client_Address
| where distinct_services >= 3
| eval detection="Kerberoasting - service ticket fan-out"
```

| Line | What it does |
|---|---|
| no `Ticket_Encryption_Type` filter | Deliberate. This catches AES and RC4 equally |
| `dc(Service_Name) by Account_Name, Client_Address` | Count how many distinct service accounts one user pulled tickets for, and from which host |
| `where distinct_services >= 3` | Tune to baseline in production. In the lab, three distinct service accounts from one source in an hour is already abnormal |

This catches evasion 1 (AES) and plain bulk roasting. It is still beaten by evasion 2 (low and slow), which is exactly why it isn't the only layer.

### Layer 3 — risk scoring, not a single gate

The mature version doesn't make a binary RC4 decision. It assigns risk points to several independent signals and alerts on the total. RC4 still counts — it's genuinely suspicious — it just no longer gets a veto over whether anything else matters.

```spl
index=windows EventCode=4769 host=DC01 earliest=-60m
| where Service_Name != "krbtgt" AND NOT match(Service_Name, "\$$")
| eval rc4_risk=if(Ticket_Encryption_Type=="0x17", 40, 0)
| eval honey_risk=if(Service_Name=="svc_sql_admin", 100, 0)
| stats sum(rc4_risk) as rc4_points max(honey_risk) as honey_points dc(Service_Name) as distinct_services values(Service_Name) as services values(Ticket_Encryption_Type) as encryption_seen by Account_Name, Client_Address
| eval volume_points=if(distinct_services>=3, 50, 0)
| eval risk_score=rc4_points + honey_points + volume_points
| where risk_score >= 40
| sort - risk_score
| eval detection="Kerberoasting - risk based"
```

| Signal | Points | Catches |
|---|---|---|
| Honey SPN requested | 100 | Any roast that touches the decoy. Instant critical on its own |
| RC4 encryption used | 40 | Default-tool roasting (Chapter 4's case) |
| 3+ distinct services | 50 | Bulk fan-out, any encryption |

A lone RC4 request scores 40 and surfaces for review. A bulk AES roast scores 50 on volume and surfaces. A honey hit scores 100 and pages someone. No single evasion drops the score to zero, because no single signal is the whole detection. That is the difference between a filter and a detection.

## Feeding it to the AI triage

The risk-scored output drops into the same Ollama pipeline as every other detection in this repo. The useful part is the `encryption_seen` and `risk_score` fields — I want to see whether the model correctly treats an AES roast (no RC4 anywhere) as serious, or whether it anchors on "no RC4, must be fine" the way the Chapter 4 detection did. Early runs suggest the small model leans on encryption type as a shortcut, which is the same trap the naive SPL fell into. That failure is worth documenting in [evaluation/ai-failures.md](../evaluation/ai-failures.md) — a model that inherits the detection's blind spot is not adding a second opinion, it's echoing the first one.

## Honest limits

- **The honey SPN is deterministic but narrow.** It catches attackers who enumerate and roast broadly. A surgical attacker who already knows the exact name of a real target account and roasts only that one will never touch the decoy. The defense is to seed several honey accounts with attractive names so the odds of stepping on one go up.
- **Fan-out needs a real baseline.** My threshold of 3 is a lab number. In production you'd measure normal per-account service-ticket diversity for a week before setting it, or you'd get buried in false positives from legitimate multi-service users.
- **Risk weights are judgment, not science.** 40/50/100 are starting points. Tuning them is the ongoing work, and it's where detection engineering actually lives — the first SPL is never the last.
- **The real fix is upstream.** Every detection here is a safety net under a bad password. gMSA accounts with 240-character auto-rotated passwords make the whole attack academic, because there is nothing left to crack. Detection buys time; it doesn't replace fixing the service accounts.

## What this chapter proves

Chapter 4 showed I can build a detection. This one shows I can break it and then build a better one — which is the loop a detection engineer runs for a living. The RC4 filter wasn't wrong, it was incomplete, and the way you find out a detection is incomplete is by attacking it yourself before someone else does.
