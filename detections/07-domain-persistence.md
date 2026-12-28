# Detection: Domain persistence — a backdoor Domain Admin

| | |
|---|---|
| **MITRE ATT&CK** | [T1098 — Account Manipulation](https://attack.mitre.org/techniques/T1098/), [T1136.002 — Create Account: Domain Account](https://attack.mitre.org/techniques/T1136/002/) |
| **Tactic** | Persistence, Privilege Escalation |
| **Data source** | Windows Security Event Log (`EventCode=4720`, `4728`) via Splunk Universal Forwarder |
| **Target** | DC01 (Domain Controller) |

## What the attack is

Once I had SYSTEM on the domain controller (Chapter 6), the next attacker question is not how to get in again but how to *stay* in. If the defender resets the compromised passwords, every credential I stole stops working. Persistence is how you survive that reset.

The simplest, most durable version is a backdoor Domain Admin: create a new account, add it to Domain Admins, and give it an innocent name. Now there is a second key to the domain that is not on anyone's radar, and resetting the original compromised account does nothing to it.

What makes it dangerous:

- **It survives remediation.** The incident team resets administrator and krbtgt and thinks they are clean, but the backdoor account still owns the domain.
- **It hides in plain sight.** Named like a service account (`svc_helpdesk`), it blends into a directory full of real service accounts.
- **It is quick.** Two commands from a SYSTEM shell on the DC.

## Attacker's path

From the `psexec` SYSTEM shell on DC01:

```
net user svc_helpdesk <password> /add
net group "Domain Admins" svc_helpdesk /add
```

The first creates the account. The second drops it into Domain Admins, the group that owns the domain. A name like `svc_helpdesk` is deliberate: in a directory full of `svc_` accounts, one more does not catch the eye on a casual look.

(In my run the interactive shell mangled the quotes on the display command, but Splunk confirmed both the account creation and the group addition landed. I removed the backdoor and closed the shell afterward, which also tore down the service `psexec` had installed.)

## What the DC logs

Creating a privileged backdoor fires two of the highest-signal events in Windows, seconds apart:

| Event | Meaning |
|---|---|
| **4720** | A user account was created (`svc_helpdesk`). |
| **4728** | A member was added to a security-enabled global group (added to Domain Admins). |

![4728 showing svc_helpdesk added to Domain Admins](../screenshots/21-persistence-4728.png)

The 4728 is specific. The Member is `CN=svc_helpdesk,CN=Users,DC=lab,DC=local`, the Group is `Domain Admins`, and the Group SID ends in `-512` — the well-known RID for Domain Admins. The Subject that performed the change is `DC01$` with SID `S-1-5-18`, which is SYSTEM: the account that made the change was the psexec session running as the computer, not a named admin. That detail matters for the detection.

## The detection

```spl
index=windows host=DC01 (EventCode=4728 OR EventCode=4732 OR EventCode=4756)
  (Group_Name="Domain Admins" OR Group_Name="Enterprise Admins" OR Group_Name="Schema Admins" OR Group_Name="Administrators")
| stats count values(Account_Name) as names values(EventCode) as codes
        min(_time) as first_seen max(_time) as last_seen by Group_Name
```

| Clause | Why |
|---|---|
| `4728 / 4732 / 4756` | Member added to a global, local, or universal security group. |
| The four group names | The crown-jewel groups. Membership in any of them is domain-dominance. |
| `by Group_Name` | One alert per sensitive group that changed. |

The `Account_Name` field comes back multivalue: the subject that made the change (`DC01$`) and the member that was added (`CN=svc_helpdesk,...`). The agent splits the two, parses the member's name out of its distinguished name, and reports who was added to which group.

The strongest form of this detection pairs the 4728 with a recent 4720 for the same account. A brand-new account added straight into Domain Admins, within seconds of being created, is almost never a legitimate administrative action. In the triage agent the member account gets enriched automatically, so its account-creation event and empty history surface alongside the group change.

## Why this surfaces as its own case

The 4728 was performed by `DC01$` (SYSTEM) and carries no attacker IP. Nothing in the event ties it back to the Kali host that ran the whole intrusion. So in the triage agent it does not fold into the Kali chain; it comes up as a separate Critical case for `svc_helpdesk`.

That is the honest, correct outcome. Tying persistence back to the intrusion that caused it needs timeline and host correlation — the psexec service install (7045) and the NTLM logon (Chapter 6) happened on the same host at the same time — rather than a shared field. I would rather the agent raise it as its own high-severity case than invent a link that is not in the data. A real SOC would pivot from this alert to the surrounding host activity to make that connection by hand.

## In the AI-triage pipeline

Added as `privileged_group_add`. It produced a standalone Critical case in the live run (`actor: svc_helpdesk, chain: T1098`), scored on the group being Domain Admins.

One thing the live run showed honestly: the small local model wrote "svc_helpdesk added themselves to Domain Admins." That is wrong — SYSTEM added the account, not the account itself — and it is a good example of why the pipeline does not trust the model's prose. The deterministic evidence recorded the real subject (`DC01$`), the verdict and severity came from the rule engine, and the response playbook is hand-written. The model summarizes; it does not decide.

## Approaches I rejected

**Alerting only on account creation (4720):** new accounts are created all the time. The signal is a new account reaching a privileged group, which is the 4728.

**Listing group members on a schedule and diffing:** that catches the state but not the act, and it can miss a quick add-then-remove. Alerting on the 4728 itself catches the change the moment it happens, even if the attacker removes the account later.

## Defending against domain persistence in production

| Defense | What it does | Effort |
|---|---|---|
| **Real-time alert on crown-jewel group changes** | The detection in this chapter. Any change to Domain / Enterprise / Schema Admins pages a human. | Low |
| **Keep privileged groups near empty** | Time-bound, approved access (PIM / just-in-time) so standing Domain Admins membership is close to zero and any addition is suspicious. | Medium |
| **Review privileged membership regularly** | Catch a backdoor that slipped past the real-time alert. | Low |
| **After an incident, audit for new accounts** | Assume persistence. Hunt for accounts created during the intrusion window before declaring the domain clean. | Low |
