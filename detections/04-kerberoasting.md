# Detection: Kerberoasting

| | |
|---|---|
| **MITRE ATT&CK** | [T1558.003 — Steal or Forge Kerberos Tickets: Kerberoasting](https://attack.mitre.org/techniques/T1558/003/) |
| **Tactic** | Credential Access |
| **Data source** | Windows Security Event Log (`EventCode=4769`) via Splunk Universal Forwarder |
| **Target** | DC01 (Domain Controller) |

## What the attack is

Kerberoasting is the bridge between "I have one set of domain creds" and "I own a service account with real privileges." Any authenticated domain user can request a Kerberos service ticket (TGS) for any service that has a Service Principal Name (SPN) registered. The ticket is encrypted with the service account's password hash. The attacker never touches the service itself — they just request the ticket, pull it offline, and crack it with hashcat or John. If the service account has a weak password, the attacker now owns whatever that account can access. In production environments that's often SQL servers, web apps, backup services, or — worst case — accounts with Domain Admin privileges.

This is not a vulnerability. It is Kerberos working exactly as designed. The protocol hands you the ticket because that's what it's for. The weakness is that service accounts are often set up with passwords that never rotate and were picked by a human, which means they crack fast.

What makes it dangerous in real intrusions:

- **Any domain user can do it.** No special privileges required. The jsmith account from Chapter 3 is enough.
- **No traffic hits the target service.** The request goes to the DC, not the service host, so the service owner sees nothing.
- **Cracking happens offline.** No failed logons, no lockouts, no network noise. The only evidence is the TGS request on the DC.
- **It scales.** One `GetUserSPNs` command pulls every roastable account in the domain in a single pass.

## Attacker's path

I worked this from the attacker's seat, same as every chapter. The recon → credential theft → detection sequence is what a real attacker would follow after finishing the BloodHound enumeration in Chapter 3.

### 1. Set up a kerberoastable target on DC01

A real domain almost always has service accounts with SPNs already registered — SQL Server, IIS app pools, backup agents, monitoring tools. In the lab I created one to simulate that:

```powershell
# On DC01 (PowerShell as Domain Admin)

# Create the service account
New-ADUser -Name "svc_sqldb" -SamAccountName "svc_sqldb" `
  -UserPrincipalName "svc_sqldb@lab.local" `
  -AccountPassword (ConvertTo-SecureString "Password123" -AsPlainText -Force) `
  -Enabled $true -PasswordNeverExpires $true `
  -Description "SQL database service account"

# Register an SPN — this is what makes it kerberoastable
Set-ADUser -Identity "svc_sqldb" -ServicePrincipalNames @{Add="MSSQLSvc/sql01.lab.local:1433"}
```

| Part | Why it matters |
|---|---|
| `svc_sqldb` | Realistic name — service accounts in production follow patterns like `svc_*`, `sql_*`, `backup_*` |
| `Password123` | A weak password that falls to rockyou.txt in seconds. This is realistic — service account passwords in the wild are often set once by an admin who picks something "temporary" and never rotates it |
| `PasswordNeverExpires` | Standard misconfiguration. Service accounts break things when their passwords rotate, so admins tick this box and forget about it |
| `MSSQLSvc/sql01.lab.local:1433` | The SPN. This tells the domain "svc_sqldb runs the SQL service on sql01." Any domain user can now request a service ticket for it |

To verify the SPN is registered:

```powershell
Get-ADUser svc_sqldb -Properties ServicePrincipalNames | Select-Object ServicePrincipalNames
```

### 2. Enumerate kerberoastable accounts from Kali

Before roasting, the attacker checks what's available. With jsmith's credentials from Chapter 3:

```bash
impacket-GetUserSPNs lab.local/jsmith:'Password1' -dc-ip 192.168.x.x -request
```

| Flag | Purpose |
|---|---|
| `lab.local/jsmith:'Password1'` | Domain credentials — any valid user works, no special privileges needed |
| `-dc-ip 192.168.x.x` | The Domain Controller to query |
| `-request` | Actually request the service tickets (TGS), don't just list the accounts |

This outputs the accounts with SPNs and, with `-request`, dumps the ticket hashes in hashcat-ready format. In a real engagement, this single command is the entire attack — the rest is offline cracking.

> **Note:** `impacket-GetUserSPNs` is part of Impacket, pre-installed on Kali. It uses the Kerberos protocol directly (port 88) — it does not need SMB, LDAP, or any service besides the DC's KDC.

![Kerberoasting from Kali](../screenshots/14-kerberoast-attack.png)

### 3. Crack the ticket offline

This is where the attacker goes silent. The cracking happens on their own machine with no network traffic. The DC has already handed over the ticket — the damage is done.

```bash
# Save the hash to a file
echo '$krb5tgs$23$*svc_sqldb$LAB.LOCAL$...<hash>...' > kerberoast.hash

# Crack with hashcat (mode 13100 = Kerberos 5 TGS-REP etype 23 / RC4)
hashcat -m 13100 kerberoast.hash /usr/share/wordlists/rockyou.txt
```

| Part | Purpose |
|---|---|
| `-m 13100` | Hash mode for Kerberos 5 TGS-REP (RC4 encrypted tickets) |
| `kerberoast.hash` | The hash dumped by GetUserSPNs |
| `rockyou.txt` | Standard wordlist; in a real engagement the attacker uses targeted lists with company-specific patterns |

If the password is weak, hashcat cracks it in seconds to minutes. The attacker now owns `svc_sqldb` and whatever it can access.

### 4. Verify the cracked credential

The attacker confirms the cracked password works:

```bash
nxc smb 192.168.x.x -u svc_sqldb -p 'Password123'
```

A `Pwn3d!` or `+` result means the credential is valid. The attacker has escalated from a regular user (jsmith) to a service account — and service accounts in production often have far more access than regular users.

## What happens after the crack — the actual break-in

This is the part people miss. Cracking the hash is not the end of the attack — it is the pivot point. Everything before this was setup. Everything after this is what causes real damage.

### The attacker's position now

After Kerberoasting, the attacker holds two sets of credentials:

| Credential | How they got it | What it can access |
|---|---|---|
| `jsmith` (regular user) | Compromised in earlier chapters (brute force / password spray) | Standard user shares, email, internal apps |
| `svc_sqldb` (service account) | Cracked from the Kerberos ticket | The SQL database server, possibly with DBA privileges |

This is **privilege escalation without touching a single exploit**. No CVE, no buffer overflow, no kernel vulnerability. The attacker used the domain's own authentication protocol to elevate from a regular user to a service account that runs production infrastructure.

### Why service accounts are high-value targets

In a real network, service accounts are often more dangerous than user accounts:

1. **They never lock out.** Failed password policies and account lockout thresholds are rarely applied to service accounts because locking one out kills the application it runs.
2. **They have standing privileges.** A service account for SQL Server typically has `db_owner` on every database, local admin on the SQL host, and sometimes `Domain Admin` if someone took a shortcut during setup.
3. **They run unattended.** No one monitors what a service account does day-to-day. An attacker using `svc_sqldb` to access the database looks identical to the application using it — there's no behavioral anomaly to flag.
4. **Their passwords never change.** The `PasswordNeverExpires` flag I set in the lab is the default in most production environments because rotating a service password requires updating every application and config that uses it.

### How this would continue in a real intrusion

From `svc_sqldb`, an attacker's next moves depend on what the account can reach:

```
Recon (Ch 3: BloodHound)
  └── jsmith has domain creds
        └── Kerberoast (Ch 4: this chapter)
              └── Crack svc_sqldb password
                    ├── Access SQL databases → dump customer data, PII, credentials stored in DB
                    ├── If svc_sqldb has local admin on the SQL host → run commands on that server
                    │     └── Dump LSASS → harvest more creds → lateral movement
                    └── If svc_sqldb has Domain Admin (misconfiguration) → game over, full domain compromise
```

The attacker didn't need a single exploit. They used:
- A stolen user credential (Chapters 1-2)
- Legitimate AD enumeration (Chapter 3)
- A protocol feature of Kerberos (Chapter 4)

Every step used the network exactly as it was designed to work. That is what makes this attack chain so effective and so hard to catch without purpose-built detections.

### Testing the break-in — what I actually ran

The theoretical attack tree above is nice, but I wanted to prove it. So I took both credential sets and pushed them as far as they would go.

**Step 1: Share enumeration — comparing access levels**

```bash
# What can svc_sqldb see?
nxc smb 192.168.x.x -u svc_sqldb -p 'Password123' --shares

# What can jsmith see?
nxc smb 192.168.x.x -u jsmith -p 'Password1' --shares
```

| Account | Authentication | ADMIN$ / C$ access | Pwn3d! |
|---|---|---|---|
| `svc_sqldb` | Succeeded | No | No |
| `jsmith` | Succeeded | READ,WRITE | Yes |

This was the first surprise. The service account I just cracked had no admin shares — it's a standard service account with limited privileges. But `jsmith` — the "regular" user brute-forced back in Chapter 1 — has full admin share access and `Pwn3d!` status. That means jsmith has local administrator or Domain Admin-level privileges on the DC. A massive misconfiguration that BloodHound should have flagged (and would have, if I'd looked more carefully at the Chapter 3 output).

**Step 2: Credential dumping — secretsdump**

`impacket-secretsdump` performs a DCSync attack: it impersonates a domain controller and asks the real DC to replicate all password hashes. This requires Replicating Directory Changes privileges — typically only Domain Admins have this.

```bash
# Try with svc_sqldb first
impacket-secretsdump lab.local/svc_sqldb:'Password123'@192.168.x.x

# Result: ACCESS DENIED
# "rpc_s_access_denied" and "ERROR_DS_DRA_BAD_DN"
# svc_sqldb doesn't have replication rights — expected for a service account
```

```bash
# Try with jsmith
impacket-secretsdump lab.local/jsmith:'Password1'@192.168.x.x

# Result: FULL SUCCESS — every hash in the domain
```

| Flag | Purpose |
|---|---|
| `lab.local/jsmith:'Password1'` | Domain credentials with DCSync privileges |
| `@192.168.x.x` | The Domain Controller to dump |

The jsmith dump returned everything:

| What was dumped | What it means |
|---|---|
| **SAM hashes** | Local accounts on the DC itself (Administrator, Guest) |
| **LSA Secrets** | Machine account keys, DPAPI master keys |
| **NTDS.DIT (via DRSUAPI)** | Every single domain account hash — Administrator, krbtgt, all users, all service accounts, all machine accounts |

**Step 3: Analyzing the dump — what the hashes revealed**

Three findings jumped out of the secretsdump output:

**Finding 1: Password reuse across accounts.** Multiple accounts shared the same NTLM hash as the domain Administrator account. Same hash = same password. In a production domain, this means compromising any one of those accounts gives you the Administrator password — and an attacker with hashcat will spot the duplicates immediately.

**Finding 2: The krbtgt hash was dumped.** The `krbtgt` account is special — it's the key that signs every Kerberos ticket in the domain. With this hash, an attacker can forge Golden Tickets: self-signed TGTs that grant access to anything in the domain, as any user, with any group membership. Golden Tickets survive password resets for every other account. The only remediation is resetting the krbtgt password twice (Active Directory keeps both the current and previous krbtgt key), which invalidates every existing Kerberos ticket in the domain and forces every user and service to re-authenticate.

**Finding 3: jsmith was Domain Admin-equivalent all along.** The fact that secretsdump succeeded with jsmith means this account has DCSync rights — typically granted only to Domain Admins, Enterprise Admins, or accounts explicitly granted Replicating Directory Changes. This means the entire Kerberoasting exercise, while valid as a technique, was unnecessary for this specific intrusion: the attacker could have gone straight from the Chapter 1 brute force to full domain compromise. That's a realistic finding — in real penetration tests, you often discover after the fact that an earlier foothold was more powerful than you realized.

### What the full compromise looks like

```
Chapter 1: Brute force jsmith's password
  ├── [Direct path — discovered after the fact]
  │     └── jsmith has DA-equivalent rights (misconfiguration)
  │           └── secretsdump: full NTDS.DIT dump
  │                 ├── Every account hash in the domain
  │                 ├── krbtgt hash → Golden Ticket (persistent access)
  │                 └── Password reuse detected across multiple accounts
  │
  └── [Attack path as executed]
        ├── Chapter 2: Password spray (same goal, stealthier)
        ├── Chapter 3: BloodHound AD enumeration (map the domain)
        └── Chapter 4: Kerberoast svc_sqldb
              ├── svc_sqldb cracked, but limited privileges
              └── Pivot back to jsmith → secretsdump → game over
```

The lesson: **the first compromised account might already be the keys to the kingdom.** An attacker who runs secretsdump early — before bothering with Kerberoasting — would have owned this domain in two steps instead of four.

### Kill chain summary: Chapters 1 through 4

| Chapter | ATT&CK technique | What the attacker gained | Detection signal |
|---|---|---|---|
| 1 — Brute force | T1110.001 | Initial foothold: `jsmith` credentials | EventCode 4625 (failed logons) from one source, one account |
| 2 — Password spray | T1110.003 | Same goal, stealthier method: low-and-slow across many accounts | EventCode 4625, many accounts from one source |
| 3 — BloodHound | T1087.002 | Domain map: who has admin, where the trusts are, shortest path to DA | EventCode 4799, mass group enumeration in seconds |
| 4 — Kerberoasting | T1558.003 | Privilege escalation: `svc_sqldb` service account password | EventCode 4769 with RC4 encryption (`0x17`) |
| 4 — Post-exploitation | T1003.006 (DCSync) | Full domain compromise: every hash, krbtgt, Golden Ticket capability | EventCode 4662 (directory service replication) |

Each chapter feeds the next. The attacker needs valid creds (Ch 1-2) before they can enumerate (Ch 3), and they need the domain map (Ch 3) to know which service accounts are worth roasting (Ch 4). This isn't four independent attacks — it is one intrusion in four stages. And as the post-exploitation proved, sometimes the first credential you crack is already more powerful than you realize — the entire chain could have collapsed to two steps if the attacker had tested jsmith's privileges earlier.

## What the DC logs

Every TGS request generates **Event ID 4769** (A Kerberos service ticket was requested). The key field is `Ticket_Encryption_Type`:

| Encryption type | Hex value | What it means |
|---|---|---|
| RC4-HMAC | `0x17` | The old, weak cipher. Kerberoasting tools request this by default because RC4 tickets are fast to crack. Modern domains should not be using RC4 at all |
| AES256-CTS-HMAC-SHA1 | `0x12` | The strong default on Server 2012+. Normal service ticket requests use this. If a ticket was requested with AES, it's probably legitimate |

The detection signal: **a TGS request with RC4 encryption (`0x17`) for a service account, from a user account that isn't the service itself.** Normal applications use AES because modern Windows defaults to it. An attacker's tool explicitly downgrades to RC4 because it's crackable.

## The detection

```spl
index=windows EventCode=4769 host=DC01 Ticket_Encryption_Type=0x17 earliest=-60m
| where Service_Name != "krbtgt" AND NOT match(Service_Name, "\$$")
| stats count dc(Service_Name) as unique_services values(Service_Name) as services_targeted by Account_Name
| where count >= 1
| eval detection="Kerberoasting - RC4 TGS Request"
| table Account_Name, count, unique_services, services_targeted, detection
```

| Line | What it does |
|---|---|
| `EventCode=4769 Ticket_Encryption_Type=0x17` | TGS requests that explicitly used RC4. This is the core signal |
| `Service_Name != "krbtgt"` | Filter out TGT renewals (krbtgt tickets are normal) |
| `NOT match(Service_Name, "\$$")` | Filter out machine accounts (they end in `$`). Computer-to-computer ticket requests are normal |
| `stats count dc(Service_Name) ... by Account_Name` | Group by the requesting user and count how many distinct services they hit |
| `where count >= 1` | Any RC4 TGS request from a user account to a non-machine service is suspicious in a modern domain. In production, you'd tune this threshold based on baseline |

### Why this detection works

Normal service ticket requests in a Server 2022 domain use AES-256 (`0x12`). The only reason a TGS request would use RC4 (`0x17`) in 2026 is:

1. A legacy application that genuinely needs RC4 (rare, and you'd whitelist it)
2. An attacker's tool explicitly requesting the weak cipher to crack offline

This makes the detection low-noise by design. Unlike the password spray (which triggers on volume) or the BloodHound detection (which triggers on group enumeration patterns), Kerberoasting detection triggers on **protocol downgrade** — a qualitatively different signal.

![4769 detection in Splunk](../screenshots/15-kerberoast-detection.png)

## Why event IDs I tried and rejected

Before settling on 4769, I checked two other approaches:

**4770 (Kerberos Service Ticket Renewal):** not useful here. Kerberoasting tools request tickets — they don't renew them. 4770 fires for legitimate service usage, not for the initial roast.

**Sysmon Event ID 1 (Process Create) on the DC:** SharpHound or Rubeus would leave process creation events if they ran locally on the DC. But in my attack chain the tool runs on Kali over the network, so no process is created on the DC. Sysmon process logging catches local execution, not remote Kerberos protocol requests.

## Defending against Kerberoasting in production

This lab proves the detection works. In a real environment, you'd layer these defenses:

| Defense | What it does | Effort |
|---|---|---|
| **Managed Service Accounts (gMSA)** | AD auto-rotates 240-character passwords. No human picks the password, so no human-strength password to crack | Medium — requires app compatibility testing |
| **Disable RC4** | Force AES-only via Group Policy. If nothing can request RC4, there's nothing to crack (and the detection fires on day zero if someone tries) | High — breaks legacy apps that actually need RC4 |
| **Long, random service account passwords** | A 30+ character random password survives hashcat even with RC4. Cheap defense if gMSA isn't feasible | Low |
| **Monitor 4769 with RC4 filter** | The detection in this chapter. Even if cracking succeeds, you see it happen | Low |
| **Honey SPNs** | Register an SPN on a decoy account that nothing uses. Any TGS request for it is an attacker — zero false positives | Low |
