# CASE-SAMPLE-01: Password Spraying, Domain Account, Kerberoasting, DCSync

| Field | Value |
|---|---|
| Verdict | **True Positive** |
| Severity | **Critical** (rule floor Critical) |
| Risk score | 100/100 |
| Confidence | n/a |
| Needs human review | YES |
| Window | 2026-12-20 18:00:05 UTC to 2026-12-20 18:15:04 UTC |
| Actor accounts | jsmith |
| Actor source IPs | 192.168.56.50 |
| Confirmed compromised | jsmith |
| ATT&CK | T1110.003, T1087.002, T1558.003, T1003.006 |

## Why a human needs to review this
- AI analysis disabled (--no-llm); verdict and severity come from the rule engine only.

## Summary
Rule-based result only; no AI summary for this case.

## Attack chain
| # | Stage | Detection | Actor | First seen | Last seen | Events |
|---|---|---|---|---|---|---|
| A1 | 1. Credential attack | Password Spray (T1110.003) | 192.168.56.50 | 2026-12-20 18:00:05 UTC | 2026-12-20 18:00:40 UTC | 30 |
| A3 | 2. Discovery | AD Enumeration (BloodHound) (T1087.002) | jsmith | 2026-12-20 18:05:00 UTC | 2026-12-20 18:06:10 UTC | 24 |
| A4 | 3. Credential theft | Kerberoasting (RC4 TGS request) (T1558.003) | jsmith | 2026-12-20 18:10:00 UTC | 2026-12-20 18:10:02 UTC | 2 |
| A5 | 4. Domain compromise | DCSync (directory replication by non-DC) (T1003.006) | jsmith | 2026-12-20 18:15:00 UTC | 2026-12-20 18:15:04 UTC | 3 |

**Why these alerts are one case:**
- account 'jsmith' authenticated from 192.168.56.50
- 'jsmith' was sprayed from 192.168.56.50 and then logged on successfully

## Response
Playbook steps are written by hand and always apply. AI steps are additional suggestions.

### Containment
- Assume full domain compromise. Disable the account that performed replication. *(playbook)*
- Reset the krbtgt password twice, waiting for replication between resets, to invalidate forged tickets. *(playbook)*
- Reset Domain Admin and other privileged credentials. *(playbook)*
- Reset the passwords of every targeted service account to long random values (25+ characters); the tickets may already be cracking offline. *(playbook)*
- Disable the requesting account and revoke its tickets. *(playbook)*
- Disable or reset the enumerating account and revoke its Kerberos tickets. *(playbook)*
- Isolate the host the enumeration ran from. *(playbook)*
- Block the source IP at the firewall, or isolate it with EDR if it is an internal host. *(playbook)*
- Force a password reset and revoke sessions for any account that logged on successfully from the source. *(playbook)*

### Investigation
- Review who holds replication rights on the domain root and remove any non-DC principal. *(playbook)*
- Hunt for Golden Ticket use: service ticket activity with no matching TGT request, odd ticket lifetimes. *(playbook)*
- Hunt for logons BY the targeted service accounts from unusual hosts after the request time. *(playbook)*
- Check each targeted service account's group memberships and rights. *(playbook)*
- Hunt the source host for collector output (SharpHound/BloodHound zip and JSON files). *(playbook)*
- Review what the account did after the enumeration: ticket requests, new logons, group changes. *(playbook)*
- Check for any 4624 (successful logon) from the source after the failures; ignore ANONYMOUS LOGON null sessions. *(playbook)*
- Confirm whether the source host is owned by a sanctioned test, and get that confirmation in writing. *(playbook)*
- Review the account lockout policy; a spray stays under the lockout threshold by design. *(playbook)*

### Escalation
- Declare a major incident: notify the incident commander and management. *(playbook)*
- Escalate to L2/IR as credential theft. *(playbook)*
- Escalate to L2: AD enumeration means the attacker is mapping paths to Domain Admin. *(playbook)*
- Open an incident ticket and notify the IR lead. *(playbook)*
- If any sprayed account logged on successfully, escalate as an account compromise. *(playbook)*

### Hardening (after containment)
- Audit replication rights regularly; only domain controllers should hold them.
- Set msDS-SupportedEncryptionTypes to 24 (AES only) on service accounts and move them to gMSAs.
- Restrict SAMR remote enumeration (Network access: Restrict clients allowed to make remote calls to SAM).
- Enforce MFA and a banned-password list; spraying lives on common passwords.

## Next searches
Everything 'jsmith' did, in time order:
```spl
index=windows host="DC01" earliest=-24h (Account_Name="jsmith" OR Account_Name="jsmith@*")
| table _time EventCode Account_Name Service_Name Group_Name Source_Network_Address Client_Address Logon_Type
| sort _time
```
All logon activity from 192.168.56.50, grouped by outcome:
```spl
index=windows host="DC01" earliest=-24h EventCode IN (4624,4625) (src="192.168.56.50" OR Source_Network_Address="192.168.56.50")
| stats count min(_time) as first max(_time) as last by EventCode, Account_Name, Logon_Type
```
Did a roasted service account get used afterwards? (a cracked ticket shows up as its logons):
```spl
index=windows host="DC01" EventCode=4624 earliest=-24h (Account_Name="sservice" OR Account_Name="svc_sqldb")
| stats count min(_time) as first by Account_Name, Source_Network_Address, Logon_Type
```

## Risk factors (rule engine)
| Points | Reason |
|---|---|
| +90 | Highest-risk detection: DCSync (directory replication by non-DC) (T1003.006) |
| +45 | Multi-stage: 4 distinct ATT&CK techniques by the same actor |
| +25 | Credential confirmed compromised: sprayed account(s) jsmith then logged on successfully |
| +0 | Source 192.168.56.50 is listed as an authorized scanner. This does NOT lower severity: respond first, verify authorization second |
| +10 | Behaviour not seen in the prior baseline window: jsmith/4662, jsmith/4799 |

## Evidence
- **E1** `detection:password_spray (A1)` EventCode 4625 (FAILED logon) on DC01 from 192.168.56.50: 30 failures against 6 distinct accounts (administrator, jsmith, mjones, alee, bwilson, kpatel) between 2026-12-20 18:00:05 UTC and 2026-12-20 18:00:40 UTC.
- **E2** `detection:password_spray (A1)` Source 192.168.56.50 context: kali - Penetration testing workstation (lab) (criticality: low) [listed as authorized scanner].
- **E3** `detection:ad_enumeration (A3)` EventCode 4799 (security-enabled local group membership enumerated) on DC01: account 'jsmith' enumerated 12 security groups (Administrators, Backup Operators, Remote Desktop Users, Server Operators, Account Operators, Print Operators, Users, Guests, Event Log Readers, Distributed COM Users, IIS_IUSRS, Cryptographic Operators) in 24 events between 2026-12-20 18:05:00 UTC and 2026-12-20 18:06:10 UTC.
- **E4** `detection:kerberoast_rc4 (A4)` EventCode 4769 (Kerberos service ticket (TGS) requested) on DC01: account 'jsmith' requested 2 service ticket(s) for 2 service(s) (svc_sqldb, sservice) between 2026-12-20 18:10:00 UTC and 2026-12-20 18:10:02 UTC.
- **E5** `detection:kerberoast_rc4 (A4)` Ticket encryption: 0x17 = RC4-HMAC (weak, crackable offline fast).
- **E6** `detection:kerberoast_rc4 (A4)` Requests came from client address(es): 192.168.56.50.
- **E7** `detection:kerberoast_rc4 (A4)` Targeted services with inventory tags: svc_sqldb (service account); sservice (service account).
- **E8** `detection:dcsync (A5)` EventCode 4662 (operation performed on an Active Directory object) on DC01: account 'jsmith' exercised directory replication rights (DS-Replication-Get-Changes GUIDs) 3 time(s) between 2026-12-20 18:15:00 UTC and 2026-12-20 18:15:04 UTC. A user account, not a domain controller, requested replication: this is the DCSync pattern used to pull every password hash, including krbtgt.
- **E9** `enrichment:ip:192.168.56.50` Last 24h from 192.168.56.50: failed logons for administrator, alee, bwilson, jsmith, kpatel, mjones.
- **E10** `enrichment:ip:192.168.56.50` Successful logons (4624) from 192.168.56.50 by real accounts: jsmith x2 (network (SMB, etc.), first 2026-12-20 18:01:10 UTC).
- **E11** `enrichment:ip:192.168.56.50` Account(s) jsmith FAILED from 192.168.56.50 and then SUCCEEDED from 192.168.56.50: the spray found a valid password.
- **E12** `enrichment:ip:192.168.56.50` 3 4624 events from 192.168.56.50 were ANONYMOUS LOGON null sessions. These are SMB noise, not a person authenticating, and are excluded from compromise checks.
- **E13** `enrichment:ip:192.168.56.50` 192.168.56.50 prior history (7d before the detection window): 0 logon events. Inventory: kali - Penetration testing workstation (lab) (criticality: low) [listed as authorized scanner].
- **E14** `enrichment:account:jsmith` Account 'jsmith' activity in the last 24h: 4624 successful logon x2; 4625 FAILED logon x5; 4662 operation performed on an Active Directory object x3; 4672 special privileges assigned to new logon (admin-equivalent session) x2; 4768 Kerberos TGT requested x3; 4769 Kerberos service ticket (TGS) requested x2; 4799 security-enabled local group membership enumerated x24.
- **E15** `enrichment:account:jsmith` Account 'jsmith' received special privileges at logon (4672): it holds admin-equivalent rights.
- **E16** `enrichment:account:jsmith` Account 'jsmith' authenticated from: 192.168.56.50 (12 events).
- **E17** `baseline:jsmith` Account 'jsmith' generated no 4662 (operation performed on an Active Directory object) events in the prior 7d: this behaviour is new for the account.
- **E18** `baseline:jsmith` Account 'jsmith' generated 6 4769 (Kerberos service ticket (TGS) requested) events in the prior 7d: the event type itself is not new for this account.
- **E19** `baseline:jsmith` Account 'jsmith' generated no 4799 (security-enabled local group membership enumerated) events in the prior 7d: this behaviour is new for the account.
- **E20** `correlation` Alerts linked because account 'jsmith' authenticated from 192.168.56.50.
- **E21** `correlation` Alerts linked because 'jsmith' was sprayed from 192.168.56.50 and then logged on successfully.
- **E22** `rules` Rule-based risk factor (+90): Highest-risk detection: DCSync (directory replication by non-DC) (T1003.006).
- **E23** `rules` Rule-based risk factor (+45): Multi-stage: 4 distinct ATT&CK techniques by the same actor.
- **E24** `rules` Rule-based risk factor (+25): Credential confirmed compromised: sprayed account(s) jsmith then logged on successfully.
- **E25** `rules` Rule-based risk factor (+0): Source 192.168.56.50 is listed as an authorized scanner. This does NOT lower severity: respond first, verify authorization second.
- **E26** `rules` Rule-based risk factor (+10): Behaviour not seen in the prior baseline window: jsmith/4662, jsmith/4799.

## Guardrail log
- No model output to check: rule engine only.

