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
  -AccountPassword (ConvertTo-SecureString "SQLAdmin2024!" -AsPlainText -Force) `
  -Enabled $true -PasswordNeverExpires $true `
  -Description "SQL database service account"

# Register an SPN — this is what makes it kerberoastable
Set-ADUser -Identity "svc_sqldb" -ServicePrincipalNames @{Add="MSSQLSvc/sql01.lab.local:1433"}
```

| Part | Why it matters |
|---|---|
| `svc_sqldb` | Realistic name — service accounts in production follow patterns like `svc_*`, `sql_*`, `backup_*` |
| `SQLAdmin2024!` | A password that looks complex but will fall to a targeted wordlist in minutes. This is realistic — service account passwords in the wild are often set once and never rotated |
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
nxc smb 192.168.x.x -u svc_sqldb -p 'SQLAdmin2024!'
```

A `Pwn3d!` or `+` result means the credential is valid. The attacker has escalated from a regular user (jsmith) to a service account — and service accounts in production often have far more access than regular users.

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
