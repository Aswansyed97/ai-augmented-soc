# Detection: AS-REP Roasting

| | |
|---|---|
| **MITRE ATT&CK** | [T1558.004 — Steal or Forge Kerberos Tickets: AS-REP Roasting](https://attack.mitre.org/techniques/T1558/004/) |
| **Tactic** | Credential Access |
| **Data source** | Windows Security Event Log (`EventCode=4768`, `4738`) via Splunk Universal Forwarder |
| **Target** | DC01 (Domain Controller) |

## What the attack is

Kerberoasting in Chapter 4 needed a foothold. I had to be jsmith to request those tickets. AS-REP Roasting needs nothing beyond network access to the Domain Controller and a username to try. No account, no password.

Normally, before the DC hands you a Kerberos TGT, it makes you prove you know the account's password. You encrypt the current timestamp with your password hash and send it over, and the DC decrypts it to confirm. That step is pre-authentication. But an account can have the flag "Do not require Kerberos preauthentication" set, and for those accounts the DC skips the check. It replies to anyone who asks with an AS-REP, and part of that reply is encrypted with the account's password hash. Request it, pull it offline, crack it. The account's password falls out.

Accounts end up with this flag for legacy application compatibility, and then nobody turns it back off. One forgotten flag is a free, crackable hash that an unauthenticated attacker can grab.

What makes it dangerous:

- **Zero credentials required.** This is often the first move against a domain, before the attacker has any foothold at all.
- **No pre-auth means no failed logon.** The attacker never guesses a password, so there are no 4625s and no lockouts.
- **Cracking is offline.** Same as Kerberoasting, the only evidence is the request on the DC.
- **It only needs usernames.** Attackers get those from OSINT, a previous breach, or a naming convention like first-initial-lastname.

The catch, and the reason this is a detection and not a daily event, is that it only works against accounts where an admin left pre-auth disabled. That makes any AS-REP for such an account worth looking at.

## Attacker's path

Attacker's seat first, same as every chapter.

### 1. Create the vulnerable account on DC01

A real domain usually already has a legacy account with pre-auth disabled. I created one to stand in for it:

```powershell
# On DC01 (PowerShell as Domain Admin)
New-ADUser -Name "svc_legacy" -SamAccountName svc_legacy `
  -AccountPassword (ConvertTo-SecureString 'Legacy2026!' -AsPlainText -Force) -Enabled $true

# The flag that makes it roastable
Set-ADAccountControl -Identity svc_legacy -DoesNotRequirePreAuth $true

# Confirm
Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true} -Properties DoesNotRequirePreAuth | Select Name
```

`Set-ADAccountControl -DoesNotRequirePreAuth $true` is the whole vulnerability. Everything else is normal account creation.

### 2. Find the roastable accounts

There are two discovery paths, and which one you use depends on whether you already have a credential. Both matter, because they leave different traces.

**Path A — unauthenticated, with a username list.** This is what I ran. Without creds you can't ask AD for the list, so you feed it names and let the DC tell you which ones are roastable:

```bash
impacket-GetNPUsers lab.local/ -dc-ip 192.168.x.x -usersfile users.txt -no-pass -format hashcat
```

| Flag | What it does |
|---|---|
| `-no-pass` | No credentials. This is the point of the attack. |
| `-usersfile users.txt` | Without creds you can't enumerate accounts, so you feed it names to try. |
| `-format hashcat` | Outputs the hash ready for cracking (hashcat mode 18200). |

The tool tries each name. Accounts that require pre-auth come back with "doesn't have UF_DONT_REQUIRE_PREAUTH set," names that don't exist throw `KDC_ERR_C_PRINCIPAL_UNKNOWN`, and svc_legacy returns a hash.

![GetNPUsers pulling the AS-REP hash with no credentials](../screenshots/16-asrep-attack.png)

```
$krb5asrep$23$svc_legacy@LAB.LOCAL:effa77b...
```

The `$23$` is RC4, the fast one to crack.

**Path B — authenticated, once you have any domain cred.** The moment an attacker owns even one low-privilege account (say jsmith from the earlier chapters), they stop guessing names. They ask AD directly for every account with the flag:

```bash
# impacket does the LDAP query for you when you supply a credential
impacket-GetNPUsers lab.local/jsmith:'<password>' -dc-ip 192.168.x.x -request -format hashcat
```

Under the hood that is an LDAP search for the pre-auth bit in userAccountControl (`4194304` = `0x400000`):

```
(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))
```

Path B is the realistic one in a live intrusion, and it is noisier on the defender side because it pulls tickets for every vulnerable account at once. Running it is the next hands-on step in my lab; I have the single-account unauthenticated path captured above.

### 3. Targeted AS-REP roasting (privilege abuse)

There's a nastier variant. If an attacker has write access over another account (GenericWrite, GenericAll, or Write-Property on userAccountControl — the kind of edge BloodHound surfaces), they don't need to wait for a misconfigured account. They set the flag themselves, roast, then put it back:

```powershell
# With write access over a target account:
Set-ADAccountControl -Identity victim -DoesNotRequirePreAuth $true
#   ... roast from Kali ...
Set-ADAccountControl -Identity victim -DoesNotRequirePreAuth $false
```

This turns a write permission most people ignore into a crackable credential. It's why the Chapter 3 BloodHound output matters: those "who can write to whom" edges are exactly what enables this. I haven't run the targeted variant in the lab yet; it's on the list, and the detection below catches it the same way, because the roast still produces a 4768 with no pre-auth.

### 4. Crack it offline

```bash
hashcat -m 18200 asrep.hash /usr/share/wordlists/rockyou.txt
```

`-m 18200` is the mode for Kerberos AS-REP (etype 23 / RC4). A weak password falls in seconds to minutes. Cracking svc_legacy to recover its plaintext is the step I'll run to close the loop; the hash above is captured and ready for it.

## What happens after the crack — from outsider to insider

This is the part that makes AS-REP roasting worse than it first looks. With Kerberoasting you were already inside and moved sideways. With AS-REP roasting you started with nothing, and the crack turns you into an authenticated domain user.

That single step unlocks the entire rest of this repo. Once svc_legacy's password is cracked, the attacker can do everything the earlier chapters needed a starting credential for:

```
AS-REP Roast (this chapter, no credentials)
  └── crack svc_legacy  →  now an authenticated domain user
        ├── BloodHound enumeration (Ch 3)  →  map the domain
        ├── Kerberoast every SPN (Ch 4)     →  crack service accounts
        └── if any cracked account has replication rights → DCSync (krbtgt) → full domain compromise
```

AS-REP roasting is the front door. It's the technique that answers "how does an attacker with *zero* access get their first domain credential," and the answer is "one forgotten checkbox." That's why it belongs at the top of the kill chain even though it's technically the same ticket-cracking idea as Kerberoasting.

Whether svc_legacy itself is high-value depends on what it can reach. In my lab I created it as a plain user, so the win is the foothold, not the account's own privileges. In a real domain these legacy pre-auth-disabled accounts are often old service accounts with standing access, which makes the crack both the foothold and a privilege win at once.

## What the DC logs

AS-REP Roasting generates **Event 4768 (a Kerberos TGT was requested)** with one field that gives it away:

| Field | Normal logon | AS-REP Roasting |
|---|---|---|
| `Pre_Authentication_Type` | `2` (encrypted timestamp) | `0` (none) |

`Pre_Authentication_Type=0` means the DC issued a TGT without checking a password, which is the exact condition the attack relies on. The other useful fields are `Account_Name` (the account being roasted, the victim) and `Client_Address` (where the request came from, the attacker).

![4768 with pre-auth type 0 in Splunk](../screenshots/17-asrep-detection.png)

Note the difference from Kerberoasting: in a 4769 the account name is the attacker's compromised account, but in an AS-REP 4768 the account name is the victim. There is no authenticated attacker to name, so the only pointer to the attacker is the source address.

## The detections

One attack gives you four things worth catching: the roast itself, the sweep across many accounts, a decoy that only an attacker would touch, and the misconfiguration being introduced in the first place.

### Detection 1 — the roast (the core signal)

```spl
index=windows host=DC01 EventCode=4768 Pre_Authentication_Type=0 NOT Account_Name="*$"
| stats count values(Account_Name) as targets values(Ticket_Encryption_Type) as etypes
        min(_time) as first_seen max(_time) as last_seen by Client_Address
```

| Clause | Why |
|---|---|
| `EventCode=4768` | The TGT request. |
| `Pre_Authentication_Type=0` | The signal: a ticket issued with no pre-auth. |
| `NOT Account_Name="*$"` | Drop machine accounts, which have their own Kerberos behavior. |
| `by Client_Address` | Group by the source address, because that is the attacker here, not the account. |

I checked the field name in Splunk before writing this, after the lesson from the DCSync detection in the AI-triage work, where I matched a parsed field that had been flattened and the detection silently missed. Here I confirmed in Splunk Web that the event really does expose `Pre_Authentication_Type=0` and that `Client_Address` holds the Kali address, then wrote the query against those exact fields. It matched on the first run.

### Detection 2 — the enumeration sweep

Path B (authenticated) and any multi-account roast pull tickets for several accounts in a burst from one source. A legitimate app with pre-auth disabled requests its own TGT on a predictable schedule; it does not request type-0 tickets for a dozen different accounts in a few seconds. So the sweep is: many distinct victim accounts, one source, short window.

```spl
index=windows host=DC01 EventCode=4768 Pre_Authentication_Type=0 NOT Account_Name="*$"
| stats dc(Account_Name) as accounts_roasted values(Account_Name) as targets
        min(_time) as first_seen max(_time) as last_seen by Client_Address
| where accounts_roasted >= 3
```

In my lab only one account is vulnerable, so this stays quiet here; it earns its keep in a real domain with several roastable accounts. In the triage agent the same idea shows up as the source IP correlating multiple victims into one case.

### Detection 3 — a honey account (zero false positives)

This mirrors the honey SPN from Chapter 4, part 2. Create a decoy account, set the pre-auth flag on it, and make sure nothing legitimate ever uses it. No application requests its ticket, so any type-0 4768 for it is an attacker running a roast. There's no baseline to tune and no false positive to explain.

```powershell
# On DC01 - the tripwire
New-ADUser -Name "svc_backup_old" -SamAccountName svc_backup_old `
  -AccountPassword (ConvertTo-SecureString '<long-random>' -AsPlainText -Force) -Enabled $true
Set-ADAccountControl -Identity svc_backup_old -DoesNotRequirePreAuth $true
```

```spl
index=windows host=DC01 EventCode=4768 Pre_Authentication_Type=0 Account_Name="svc_backup_old"
| stats count min(_time) as first_seen max(_time) as last_seen by Client_Address
```

Any hit is an incident. Standing up this canary is the next thing I'll add to the lab.

### Detection 4 — catch the flag being set

The detections above catch the attack. This one catches the mistake that makes the attack possible, or an attacker setting the flag on purpose for the targeted roast in step 3. When pre-auth is disabled on an account, the DC logs **Event 4738 (user account changed)** with the new userAccountControl value.

```spl
index=windows host=DC01 EventCode=4738
| search "Don't Require Preauth" OR userAccountControl="*4194304*"
| table _time Account_Name Target_Account_Name Subject_Account_Name
```

I'd verify the exact field wording in Splunk before trusting this one, same as I did for 4768, because 4738 formats the UAC change differently across versions. Catching the flag change turns AS-REP roasting from "hope nobody left a checkbox on" into "I get told the moment someone does."

## In the AI-triage pipeline

I added Detection 1 to the triage agent as `asrep_roast`. Two things are specific to AS-REP:

- The **actor is the source IP**, not an account, so the agent attributes the alert to the Kali address and records svc_legacy as the roasted target.
- Because the actor is the Kali address, the agent **correlated this into the same case** as the password spray, Kerberoasting, and DCSync from the earlier chapters, all of which came from the same host. The live run produced one Critical case with the chain `T1110.003 → T1558.003 → T1558.004 → T1003.006`.

The full live run, including this correlation, is written up in [ai-triage/live-validation.md](../ai-triage/live-validation.md).

## Kill chain summary: Chapters 1 through 5

| Stage | Chapter | Technique | ATT&CK | Primary event |
|---|---|---|---|---|
| Entry (no creds) | 5 | AS-REP Roasting | T1558.004 | 4768 (pre-auth 0) |
| Credential attack | 1, 2 | Brute force, Password spray | T1110.001, T1110.003 | 4625 |
| Discovery | 3 | BloodHound / AD enumeration | T1087.002 | 4799 |
| Credential theft | 4 | Kerberoasting | T1558.003 | 4769 (RC4) |
| Domain compromise | 4 (post-ex) | DCSync | T1003.006 | 4662 |

AS-REP roasting sits at the top because it's the one technique here that needs nothing to begin. Everything below it assumes a credential; this is how an attacker gets the first one.

## Approaches I rejected

**Matching on `Ticket_Encryption_Type=0x17` alone:** too broad. RC4 shows up in normal and other malicious Kerberos traffic. The `Pre_Authentication_Type=0` field is what actually identifies AS-REP Roasting.

**Only alerting on the flag change (4738) and not the roast:** that catches the misconfiguration but misses an account that was already vulnerable before logging was turned on. I want both the flag change and the roast, which is why Detection 4 is additional, not a replacement.

## Defending against AS-REP Roasting in production

| Defense | What it does | Effort |
|---|---|---|
| **Remove the pre-auth flag** | Clear "Do not require Kerberos preauthentication" everywhere it isn't truly needed. The attack has nothing to hit. | Low |
| **Audit for the flag regularly** | `Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true}` on a schedule, so a new one gets caught before an attacker finds it. | Low |
| **Alert on the flag being set** | Detection 4. Catch the misconfiguration or the targeted-roast setup as it happens. | Low |
| **Strong passwords on any account that must keep it** | If pre-auth genuinely can't be enabled, a long random password or a gMSA survives offline cracking. | Low to medium |
| **Honey account** | Detection 3. A decoy with the flag set and no legitimate use; any request is an attacker. | Low |
| **Monitor 4768 with pre-auth type 0** | Detections 1 and 2. Even if a hash is grabbed, you see it happen. | Low |
