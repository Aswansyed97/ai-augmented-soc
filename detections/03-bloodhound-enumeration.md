# Detection: Active Directory Enumeration (BloodHound)

| | |
|---|---|
| **MITRE ATT&CK** | [T1087.002 — Account Discovery: Domain Account](https://attack.mitre.org/techniques/T1087/002/) |
| **Tactic** | Discovery |
| **Data source** | Windows Security Event Log (`EventCode=4799`) via Splunk Universal Forwarder |
| **Target** | DC01 (Domain Controller) |

## What the attack is

Once an attacker has any valid domain credential, the next move is almost never to attack straight away. It is to map the ground. BloodHound (and its collector SharpHound, or the Python port `bloodhound-python`) pulls the entire directory over LDAP: every user, group, computer, session, ACL and trust. It then graphs the shortest path from the account you already own to Domain Admin. It turns "I have one low-priv user" into "here are the three hops to owning the domain." This is the recon step that makes privilege escalation a straight line instead of a guess.

## Attacker's path to running it

I worked this from the attacker's seat first, because the recon is the interesting part and it is what actually leaves the evidence I later detect.

### 1. Find the real domain name with no tooling trust

I started with just the DC's IP and no idea of the AD domain name. `nslookup dc01` only gave me `dc01.localdomain` — a generic DNS suffix, not the Active Directory domain. Useless for the attack.

The domain name is sitting in the open, though. LDAP will answer an anonymous bind for its naming contexts:

```bash
ldapsearch -x -H ldap://192.168.x.x -s base namingContexts
```

| Flag | Purpose |
|---|---|
| `-x` | Simple auth — here, anonymous. No credentials needed |
| `-H ldap://...` | The DC's LDAP endpoint (port 389) |
| `-s base` | Scope: read only the root entry, not a full subtree search |
| `namingContexts` | The one attribute I want — it lists the directory's partitions |

That came back with `DC=lab,DC=local`. The domain is `lab.local`. No credentials spent, nothing that looks like an attack — just a protocol answering a question it is designed to answer.

### 2. Get a working credential

The password spray from Chapter 2 was built to fail (it generates the 4625 events on purpose). So for the enumeration step I set a deliberately weak password on a low-priv user to simulate a credential an attacker had already phished or sprayed successfully:

```powershell
Set-ADAccountPassword -Identity jsmith -Reset -NewPassword (ConvertTo-SecureString "Password1" -AsPlainText -Force)
```

Then I confirmed the credential actually works before wasting a collection run on it:

```bash
nxc smb 192.168.x.x -u jsmith -p 'Password1'
```

`nxc` returned `Pwn3d!` — the credential is valid against the DC over SMB. Now I have what BloodHound needs: one valid domain user.

### 3. Run the collection

```bash
bloodhound-python -u jsmith -p 'Password1' -d lab.local -ns 192.168.x.x -c All
```

| Flag | Purpose |
|---|---|
| `-u jsmith` | The compromised username |
| `-p 'Password1'` | Its password |
| `-d lab.local` | The AD domain (found in step 1) |
| `-ns 192.168.x.x` | Name server — point DNS resolution at the DC itself |
| `-c All` | Collection method: grab everything (users, groups, sessions, ACLs, trusts) |

One run, about four seconds: 8 users, 52 groups, 2 computers, 3 GPOs, 3 OUs, 22 containers. Seven JSON files dropped, ready to import into the BloodHound GUI and graph the path to Domain Admin.

![BloodHound collection from Kali](../screenshots/11-bloodhound-collection.png)

## Detection logic (SPL)

Now the defender's side. The problem with detecting BloodHound is that LDAP enumeration is *supposed* to be quiet — it uses the same reads a normal domain-joined machine makes all day.

I tried two events that looked promising on paper and both were dead ends in this lab:

| Event | Why it failed here |
|---|---|
| `4662` (Directory Service Access) | The audit policy was on, but 4662 also needs a **SACL** set on the AD objects. Without SACLs, Windows logs nothing. |
| `1644` (LDAP search logging) | The registry key fired it, but 1644 goes to the **Directory Service** event log — which my forwarder isn't shipping. Only the Security log is forwarded. |

What *did* work was **4799 — a security-enabled local group membership was enumerated.** BloodHound queries group after group to build its graph, and each query leaves a 4799. One account hitting many distinct groups in seconds is the signature.

```spl
index=windows EventCode=4799 host=DC01 earliest=-60m
| stats count dc(Group_Name) as unique_groups values(Group_Name) as groups_hit by Account_Name
| where count >= 5
| eval detection="AD Enumeration - Possible BloodHound"
| table Account_Name, count, unique_groups, groups_hit, detection
```

### Line-by-line

| Clause | What it does |
|---|---|
| `index=windows EventCode=4799 host=DC01` | Group-enumeration events from the Domain Controller only |
| `earliest=-60m` | Rolling 60-minute window (wide enough to beat forwarder batch delay) |
| `stats count dc(Group_Name) as unique_groups values(Group_Name) as groups_hit by Account_Name` | Per account: total events, count of distinct groups, and the group names |
| `where count >= 5` | Fire only when one account enumerated 5+ groups — a human admin doesn't do this |
| `eval detection=...` | Label the hit |
| `table ...` | Clean output for the analyst |

When I ran it, `jsmith` lit up: one non-admin account, 4 distinct groups — Administrators, Distributed COM Users, Remote Desktop Users, Remote Management Users. (The raw event count climbs each time the collector runs — 8 on the first pass, 16 after a second — but the signature is the four distinct privileged groups from a single regular user.) Those four groups are exactly the ones an attacker cares about, because they are the ones that grant a path onto a box.

![4799 detection in Splunk](../screenshots/12-bloodhound-detection.png)

## A real timing gotcha

My first detection runs returned zero. The events existed — I could see them with a wider window — but a tight `earliest=-5m` missed them. The Splunk **Universal Forwarder batches events** and ships them on an interval, so there is a lag between the attack and the event landing in the index. Lesson: detection time windows have to account for forwarder latency, not just how recently the attack ran. I widened to `-60m` and it was reliable.

## Operationalizing — scheduled alert

| Setting | Value |
|---|---|
| Name | AD Enumeration - BloodHound Detection |
| Schedule | Cron `*/5 * * * *` (every 5 minutes) |
| Time range | Last 60 minutes |
| Trigger | Number of Results > 0 |
| Severity | High |
| Action | Add to Triggered Alerts |

## Mitigations (blue-team recommendations)

- Tier your admin accounts so a single compromised user can't enumerate the whole directory's trust paths
- Deploy honeypot/decoy objects (a fake "Domain Admin" account with a SACL) — any touch is high-fidelity attacker signal
- Alert on single-account mass group enumeration (this detection)
- Watch for the LDAP read patterns SharpHound generates (large `-c All` pulls are noisy if you log the right source)
- Restrict which accounts can read sensitive group memberships where the business allows it
