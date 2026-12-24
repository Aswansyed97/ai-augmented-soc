"""Deterministic response playbooks per detection.

These are written by hand and do not depend on the model. Every report
carries them, so even when the LLM is down or wrong the analyst still gets
correct containment, investigation and escalation steps.
"""

from __future__ import annotations

from typing import Dict, List

from .correlation import Case
from .util import dedupe

PLAYBOOKS: Dict[str, Dict[str, List[str]]] = {
    "password_spray": {
        "containment": [
            "Block the source IP at the firewall, or isolate it with EDR if it is an internal host.",
            "Force a password reset and revoke sessions for any account that logged on successfully from the source.",
        ],
        "investigation": [
            "Check for any 4624 (successful logon) from the source after the failures; ignore ANONYMOUS LOGON null sessions.",
            "Confirm whether the source host is owned by a sanctioned test, and get that confirmation in writing.",
            "Review the account lockout policy; a spray stays under the lockout threshold by design.",
        ],
        "escalation": [
            "Open an incident ticket and notify the IR lead.",
            "If any sprayed account logged on successfully, escalate as an account compromise.",
        ],
    },
    "brute_force": {
        "containment": [
            "Block the source IP and temporarily lock or reset the targeted account.",
        ],
        "investigation": [
            "Check whether the guessing ever succeeded (4624 for the same account and source).",
            "Check whether the account is privileged or a service account.",
        ],
        "escalation": ["Open an incident ticket; escalate if the account is privileged or a logon succeeded."],
    },
    "ad_enumeration": {
        "containment": [
            "Disable or reset the enumerating account and revoke its Kerberos tickets.",
            "Isolate the host the enumeration ran from.",
        ],
        "investigation": [
            "Hunt the source host for collector output (SharpHound/BloodHound zip and JSON files).",
            "Review what the account did after the enumeration: ticket requests, new logons, group changes.",
        ],
        "escalation": ["Escalate to L2: AD enumeration means the attacker is mapping paths to Domain Admin."],
    },
    "kerberoast_rc4": {
        "containment": [
            "Reset the passwords of every targeted service account to long random values (25+ characters); "
            "the tickets may already be cracking offline.",
            "Disable the requesting account and revoke its tickets.",
        ],
        "investigation": [
            "Hunt for logons BY the targeted service accounts from unusual hosts after the request time.",
            "Check each targeted service account's group memberships and rights.",
        ],
        "escalation": ["Escalate to L2/IR as credential theft."],
    },
    "kerberoast_fanout": {
        "containment": [
            "Reset the passwords of every targeted service account; AES tickets are slower to crack but still crackable.",
            "Disable the requesting account and revoke its tickets.",
        ],
        "investigation": [
            "Compare the account's ticket requests against its baseline; one account touching many SPNs quickly is not normal.",
            "Hunt for logons by the targeted service accounts from unusual hosts.",
        ],
        "escalation": ["Escalate to L2/IR as suspected Kerberoasting."],
    },
    "honey_spn": {
        "containment": [
            "Treat as a confirmed intrusion. Disable the requesting account and isolate its source host now.",
        ],
        "investigation": [
            "Pull every action by the requesting account and host in the last 24 hours.",
        ],
        "escalation": ["Escalate immediately to IR: decoy accounts have no legitimate use."],
    },
    "dcsync": {
        "containment": [
            "Assume full domain compromise. Disable the account that performed replication.",
            "Reset the krbtgt password twice, waiting for replication between resets, to invalidate forged tickets.",
            "Reset Domain Admin and other privileged credentials.",
        ],
        "investigation": [
            "Review who holds replication rights on the domain root and remove any non-DC principal.",
            "Hunt for Golden Ticket use: service ticket activity with no matching TGT request, odd ticket lifetimes.",
        ],
        "escalation": ["Declare a major incident: notify the incident commander and management."],
    },
}

HARDENING = {
    "kerberoast_rc4": "Set msDS-SupportedEncryptionTypes to 24 (AES only) on service accounts and move them to gMSAs.",
    "kerberoast_fanout": "Move service accounts to gMSAs (120-character rotating passwords make roasting pointless).",
    "password_spray": "Enforce MFA and a banned-password list; spraying lives on common passwords.",
    "dcsync": "Audit replication rights regularly; only domain controllers should hold them.",
    "ad_enumeration": "Restrict SAMR remote enumeration (Network access: Restrict clients allowed to make remote calls to SAM).",
}


def for_case(case: Case) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {"containment": [], "investigation": [], "escalation": [], "hardening": []}
    # Most damaging stage first: DCSync steps before spray steps
    ordered = sorted({(a.detection.stage, a.detection.base_risk, a.detection.id) for a in case.alerts}, reverse=True)
    for _stage, _risk, det_id in ordered:
        pb = PLAYBOOKS.get(det_id, {})
        for k in ("containment", "investigation", "escalation"):
            out[k].extend(pb.get(k, []))
        if det_id in HARDENING:
            out["hardening"].append(HARDENING[det_id])
    return {k: dedupe(v) for k, v in out.items()}
