"""Ground-truth meanings for Windows event codes and Kerberos values.

The model is never asked what an event code means. In this lab a 3B model
said 4625 was a successful logon (evaluation/ai-failures.md, finding 1).
Every code that reaches the prompt is translated here first.
"""

EVENT_MEANINGS = {
    "4624": "successful logon",
    "4625": "FAILED logon",
    "4634": "logoff",
    "4648": "logon using explicit credentials",
    "4662": "operation performed on an Active Directory object",
    "4672": "special privileges assigned to new logon (admin-equivalent session)",
    "4720": "user account created",
    "4728": "member added to security-enabled global group",
    "4732": "member added to security-enabled local group",
    "4756": "member added to security-enabled universal group",
    "4768": "Kerberos TGT requested",
    "4769": "Kerberos service ticket (TGS) requested",
    "4771": "Kerberos pre-authentication FAILED",
    "4776": "NTLM credential validation",
    "4799": "security-enabled local group membership enumerated",
}

# Event codes pulled when building an account's 24h activity profile
ACCOUNT_PROFILE_CODES = sorted(EVENT_MEANINGS)

ENCRYPTION_TYPES = {
    "0x17": "RC4-HMAC (weak, crackable offline fast)",
    "0x12": "AES256",
    "0x11": "AES128",
    "0x3": "DES",
    "0x1": "DES",
}

LOGON_TYPES = {
    "2": "interactive",
    "3": "network (SMB, etc.)",
    "4": "batch",
    "5": "service",
    "7": "unlock",
    "8": "network cleartext",
    "9": "new credentials (runas /netonly)",
    "10": "remote interactive (RDP)",
    "11": "cached interactive",
}

# DS-Replication-Get-Changes / -Get-Changes-All / -Get-Changes-In-Filtered-Set
REPLICATION_GUIDS = (
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
    "89e95b76-444d-4c62-991a-0facbeda640c",
)


def meaning(code: str) -> str:
    return EVENT_MEANINGS.get(str(code), "event (meaning not in reference table)")


def etype(value: str) -> str:
    return ENCRYPTION_TYPES.get(str(value).lower(), f"{value} (unrecognized)")


def logon_type(value: str) -> str:
    return LOGON_TYPES.get(str(value), f"type {value}")
