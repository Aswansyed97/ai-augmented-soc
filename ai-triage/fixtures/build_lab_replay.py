#!/usr/bin/env python3
"""Builds fixtures/lab-replay: synthetic Splunk results shaped like my lab.

These are not a recording. They reproduce the attack chain from Chapters 2-4
(spray from Kali -> jsmith compromised -> BloodHound -> Kerberoast -> DCSync)
with the same field names Splunk returns, so the agent can be demoed and
tested without the lab running. ANONYMOUS LOGON rows are included on purpose
to prove they are not counted as a compromise. A second, unrelated brute force
from an unknown IP checks that correlation keeps separate actors separate.

To capture real data instead:  python3 triage_agent.py --record fixtures/my-run
"""

import json
import os

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lab-replay")
T0 = 1797789600.0  # 2026-12-20 18:00:00 UTC
KALI = "192.168.56.50"
UNKNOWN = "192.168.56.77"


def t(minutes, seconds=0):
    return f"{T0 + minutes * 60 + seconds:.3f}"


FIXTURES = {
    "detect.password_spray": [{
        "src": KALI,
        "all_names": ["-", "administrator", "jsmith", "mjones", "alee", "bwilson", "kpatel"],
        "accounts": ["administrator", "jsmith", "mjones", "alee", "bwilson", "kpatel"],
        "users_hit": "6", "count": "30", "first_seen": t(0, 5), "last_seen": t(0, 40),
    }],
    "detect.brute_force": [{
        "src": UNKNOWN, "acct": "administrator", "count": "14",
        "first_seen": t(30), "last_seen": t(31, 30),
    }],
    "detect.ad_enumeration": [{
        "Account_Name": "jsmith", "count": "24", "unique_groups": "12",
        "groups_hit": ["Administrators", "Backup Operators", "Remote Desktop Users", "Server Operators",
                       "Account Operators", "Print Operators", "Users", "Guests", "Event Log Readers",
                       "Distributed COM Users", "IIS_IUSRS", "Cryptographic Operators"],
        "first_seen": t(5), "last_seen": t(6, 10),
    }],
    "detect.kerberoast_rc4": [{
        "Account_Name": "jsmith@LAB.LOCAL", "count": "2", "unique_services": "2",
        "services": ["svc_sqldb", "sservice"], "client_ips": [f"::ffff:{KALI}"],
        "first_seen": t(10), "last_seen": t(10, 2),
    }],
    "detect.asrep_roast": [{
        "Client_Address": f"::ffff:{KALI}", "count": "1", "targets": ["svc_legacy"],
        "etypes": ["0x17"], "first_seen": t(12), "last_seen": t(12),
    }],
    "detect.dcsync": [{
        "Account_Name": "jsmith", "count": "3", "first_seen": t(15), "last_seen": t(15, 4),
    }],
    "detect.pass_the_hash": [{
        "Source_Network_Address": KALI, "targets": ["-", "administrator"], "count": "1",
        "first_seen": t(18), "last_seen": t(18),
    }],
    # Persistence: a backdoor account added to Domain Admins, performed by SYSTEM (DC01$).
    # The 4728 carries no attacker IP, so this surfaces as its own case - realistic.
    "detect.privileged_group_add": [{
        "Group_Name": "Domain Admins", "codes": "4728", "count": "1",
        "names": ["DC01$", "CN=svc_helpdesk,CN=Users,DC=lab,DC=local"],
        "first_seen": t(40), "last_seen": t(40),
    }],
    "enrich.ip.logons." + KALI: [
        {"EventCode": "4625", "acct": a, "Logon_Type": "3", "count": "5", "first_seen": t(0, 5)}
        for a in ["administrator", "jsmith", "mjones", "alee", "bwilson", "kpatel"]
    ] + [
        {"EventCode": "4624", "acct": "jsmith", "Logon_Type": "3", "count": "2", "first_seen": t(1, 10)},
        {"EventCode": "4624", "acct": "ANONYMOUS LOGON", "Logon_Type": "3", "count": "3", "first_seen": t(0, 2)},
    ],
    "enrich.ip.baseline." + KALI: [{"count": "0"}],
    "enrich.ip.logons." + UNKNOWN: [
        {"EventCode": "4625", "acct": "administrator", "Logon_Type": "3", "count": "14", "first_seen": t(30)},
    ],
    "enrich.ip.baseline." + UNKNOWN: [{"count": "0"}],
    "enrich.account.activity.jsmith": [
        {"EventCode": c, "count": n, "first_seen": t(f), "last_seen": t(l)}
        for c, n, f, l in [("4624", "2", 1, 1), ("4625", "5", 0, 0), ("4662", "3", 15, 15),
                           ("4672", "2", 1, 15), ("4768", "3", 1, 15), ("4769", "2", 10, 10),
                           ("4799", "24", 5, 6)]
    ],
    "enrich.account.sources.jsmith": [{"ip": KALI, "count": "12"}],
    "enrich.account.baseline.jsmith": [{"EventCode": "4769", "count": "6"}],
}


def main():
    os.makedirs(OUT, exist_ok=True)
    for name, rows in FIXTURES.items():
        with open(os.path.join(OUT, name + ".json"), "w", encoding="utf-8") as fh:
            json.dump({"name": name, "synthetic": True, "results": rows}, fh, indent=2)
    print(f"Wrote {len(FIXTURES)} fixtures to {OUT}")


if __name__ == "__main__":
    main()
