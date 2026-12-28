"""Detection registry: SPL, ATT&CK mapping, kill-chain stage and base risk.

Each detection turns Splunk rows into Alerts. An Alert records who the
actor is (an account or a source IP), because the actor is what ties
separate alerts into one intrusion later.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set

from .config import Settings
from .events import REPLICATION_GUIDS, etype, meaning
from .inventory import Inventory
from .util import (
    as_list, dedupe, first, fmt_ts, is_real_account, is_real_ip, join_capped, norm_account, norm_ip,
    spl_quote, to_float, to_int,
)

STAGES = {
    1: "Credential attack",
    2: "Discovery",
    3: "Credential theft",
    4: "Domain compromise",
    5: "Persistence",
}

# Groups whose membership change is a domain-dominance signal
CROWN_JEWEL_GROUPS = ("Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators")


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactic: str


@dataclass
class Detection:
    id: str
    name: str
    technique: Technique
    stage: int
    base_risk: int
    event_code: str
    actor_type: str                      # "account" or "ip"
    spl_template: str
    requires_honey: bool = False
    note: str = ""

    def spl(self, s: Settings, inv: Inventory) -> str:
        honey = " OR ".join(f"Service_Name={spl_quote(h)}" for h in sorted(inv.honey_spns)) or 'Service_Name="__none__"'
        crown = " OR ".join(f"Group_Name={spl_quote(g)}" for g in CROWN_JEWEL_GROUPS)
        # Match the replication-rights GUIDs as bare full-text terms, not Properties="...".
        # Splunk flattens the parsed Properties field to "Control Access"; the GUID that
        # identifies DCSync lives in the raw event, so we search _raw for it.
        guids = " OR ".join(f'"{g}"' for g in REPLICATION_GUIDS)
        return self.spl_template.format(
            index=s.index, dc=spl_quote(s.dc_host), lookback=s.lookback,
            honey=honey, guids=guids, crown=crown,
        ).strip()

    def enabled(self, inv: Inventory) -> bool:
        return bool(inv.honey_spns) if self.requires_honey else True


@dataclass
class Alert:
    id: str
    detection: Detection
    actor_type: str
    actor: str
    first_seen: Optional[float]
    last_seen: Optional[float]
    count: int
    facts: Dict[str, object] = field(default_factory=dict)
    evidence: List[str] = field(default_factory=list)
    accounts: Set[str] = field(default_factory=set)   # actor accounts
    ips: Set[str] = field(default_factory=set)        # actor source IPs
    targets: List[str] = field(default_factory=list)  # victims (accounts / SPNs / groups)

    @property
    def label(self) -> str:
        return f"{self.detection.name} by {self.actor}"


T_SPRAY = Technique("T1110.003", "Brute Force: Password Spraying", "Credential Access")
T_GUESS = Technique("T1110.001", "Brute Force: Password Guessing", "Credential Access")
T_ENUM = Technique("T1087.002", "Account Discovery: Domain Account", "Discovery")
T_ROAST = Technique("T1558.003", "Steal or Forge Kerberos Tickets: Kerberoasting", "Credential Access")
T_ASREP = Technique("T1558.004", "Steal or Forge Kerberos Tickets: AS-REP Roasting", "Credential Access")
T_DCSYNC = Technique("T1003.006", "OS Credential Dumping: DCSync", "Credential Access")
T_PTH = Technique("T1550.002", "Use Alternate Authentication Material: Pass the Hash", "Lateral Movement")
T_ACCTMANIP = Technique("T1098", "Account Manipulation", "Persistence")

DETECTIONS: List[Detection] = [
    Detection(
        id="password_spray", name="Password Spray", technique=T_SPRAY, stage=1,
        base_risk=50, event_code="4625", actor_type="ip",
        spl_template='''
search index={index} EventCode=4625 host={dc} earliest={lookback}
| stats values(Account_Name) as all_names count min(_time) as first_seen max(_time) as last_seen by src
| eval accounts=mvfilter(all_names!="-")
| eval users_hit=mvcount(accounts)
| where users_hit > 3''',
    ),
    Detection(
        id="brute_force", name="Brute Force (single account)", technique=T_GUESS, stage=1,
        base_risk=45, event_code="4625", actor_type="ip",
        spl_template='''
search index={index} EventCode=4625 host={dc} earliest={lookback}
| eval acct=mvfilter(Account_Name!="-")
| stats count min(_time) as first_seen max(_time) as last_seen by src, acct
| where count >= 10''',
    ),
    Detection(
        id="ad_enumeration", name="AD Enumeration (BloodHound)", technique=T_ENUM, stage=2,
        base_risk=45, event_code="4799", actor_type="account",
        spl_template='''
search index={index} EventCode=4799 host={dc} earliest={lookback} NOT Account_Name="*$"
| stats count dc(Group_Name) as unique_groups values(Group_Name) as groups_hit min(_time) as first_seen max(_time) as last_seen by Account_Name
| where count >= 5''',
    ),
    Detection(
        id="kerberoast_rc4", name="Kerberoasting (RC4 TGS request)", technique=T_ROAST, stage=3,
        base_risk=60, event_code="4769", actor_type="account",
        spl_template='''
search index={index} EventCode=4769 host={dc} Ticket_Encryption_Type=0x17 earliest={lookback} Service_Name!="krbtgt" NOT Service_Name="*$"
| stats count dc(Service_Name) as unique_services values(Service_Name) as services values(Client_Address) as client_ips min(_time) as first_seen max(_time) as last_seen by Account_Name''',
    ),
    Detection(
        id="kerberoast_fanout", name="Kerberoasting (service ticket fan-out, any cipher)", technique=T_ROAST,
        stage=3, base_risk=55, event_code="4769", actor_type="account",
        note="Encryption-agnostic: catches AES roasting that the RC4 filter misses (Chapter 4, part 2).",
        spl_template='''
search index={index} EventCode=4769 host={dc} earliest={lookback} Service_Name!="krbtgt" NOT Service_Name="*$"
| stats count dc(Service_Name) as unique_services values(Service_Name) as services values(Ticket_Encryption_Type) as etypes values(Client_Address) as client_ips min(_time) as first_seen max(_time) as last_seen by Account_Name
| where unique_services >= 3''',
    ),
    Detection(
        id="honey_spn", name="Honey SPN ticket request", technique=T_ROAST, stage=3,
        base_risk=100, event_code="4769", actor_type="account", requires_honey=True,
        note="Decoy service account with no legitimate use. Any ticket request is hostile.",
        spl_template='''
search index={index} EventCode=4769 host={dc} earliest={lookback} ({honey})
| stats count values(Service_Name) as services values(Ticket_Encryption_Type) as etypes values(Client_Address) as client_ips min(_time) as first_seen max(_time) as last_seen by Account_Name''',
    ),
    Detection(
        id="asrep_roast", name="AS-REP Roasting (TGT without pre-auth)", technique=T_ASREP, stage=3,
        base_risk=55, event_code="4768", actor_type="ip",
        note="4768 with Pre_Authentication_Type=0: the DC returned a crackable AS-REP to an unauthenticated requester.",
        spl_template='''
search index={index} EventCode=4768 host={dc} earliest={lookback} Pre_Authentication_Type=0 NOT Account_Name="*$"
| stats count values(Account_Name) as targets values(Ticket_Encryption_Type) as etypes min(_time) as first_seen max(_time) as last_seen by Client_Address''',
    ),
    Detection(
        id="pass_the_hash", name="Pass-the-Hash (NTLM logon to DC)", technique=T_PTH, stage=4,
        base_risk=80, event_code="4624", actor_type="ip",
        note="NTLM network logon to the DC in a Kerberos-first domain: a replayed hash, not a typed password.",
        spl_template='''
search index={index} EventCode=4624 host={dc} earliest={lookback} Logon_Type=3 Authentication_Package=NTLM NOT Account_Name="*$"
| stats count values(Account_Name) as targets min(_time) as first_seen max(_time) as last_seen by Source_Network_Address''',
    ),
    Detection(
        id="dcsync", name="DCSync (directory replication by non-DC)", technique=T_DCSYNC, stage=4,
        base_risk=90, event_code="4662", actor_type="account",
        note="Needs 'Audit Directory Service Access' enabled on the DC, or 4662 never arrives.",
        spl_template='''
search index={index} EventCode=4662 host={dc} earliest={lookback} ({guids}) NOT Account_Name="*$"
| stats count min(_time) as first_seen max(_time) as last_seen by Account_Name''',
    ),
    Detection(
        id="privileged_group_add", name="Privileged group membership change (Domain Admins)",
        technique=T_ACCTMANIP, stage=5, base_risk=85, event_code="4728", actor_type="account",
        note="A member added to Domain Admins / Enterprise Admins / Schema Admins / Administrators. "
             "A new or unexpected account in one of these is domain-dominance persistence.",
        spl_template='''
search index={index} host={dc} earliest={lookback} (EventCode=4728 OR EventCode=4732 OR EventCode=4756) ({crown})
| stats count values(Account_Name) as names values(EventCode) as codes min(_time) as first_seen max(_time) as last_seen by Group_Name''',
    ),
]

DETECTION_BY_ID = {d.id: d for d in DETECTIONS}


def _times(row) -> tuple:
    return to_float(row.get("first_seen")), to_float(row.get("last_seen"))


def _window(row) -> str:
    f, l = _times(row)
    return f"between {fmt_ts(f)} and {fmt_ts(l)}"


def _parse_spray(det, row, s, inv):
    src = norm_ip(first(row.get("src")))
    victims = [norm_account(a) for a in as_list(row.get("accounts")) if is_real_account(a)]
    count = to_int(row.get("count"))
    return dict(
        actor=src, ips={src}, targets=victims, count=count,
        facts={"users_hit": len(victims)},
        evidence=[
            f"EventCode 4625 ({meaning('4625')}) on {s.dc_host} from {src}: {count} failures against "
            f"{len(victims)} distinct accounts ({join_capped(victims, s.max_list)}) {_window(row)}.",
            f"Source {src} context: {inv.describe_ip(src)}.",
        ],
    )


def _parse_brute(det, row, s, inv):
    src = norm_ip(first(row.get("src")))
    acct = norm_account(first(row.get("acct")))
    if not is_real_account(acct):
        return None
    count = to_int(row.get("count"))
    return dict(
        actor=src, ips={src}, targets=[acct], count=count, facts={"account": acct},
        evidence=[
            f"EventCode 4625 ({meaning('4625')}) on {s.dc_host}: {count} failures for account "
            f"'{acct}' from {src} {_window(row)}.",
            f"Source {src} context: {inv.describe_ip(src)}.",
        ],
    )


def _parse_enum(det, row, s, inv):
    acct = norm_account(first(row.get("Account_Name")))
    if not is_real_account(acct):
        return None
    groups = as_list(row.get("groups_hit"))
    count = to_int(row.get("count"))
    tags = inv.account_tags(acct)
    return dict(
        actor=acct, accounts={acct}, targets=groups, count=count,
        facts={"unique_groups": to_int(row.get("unique_groups"), len(groups))},
        evidence=[
            f"EventCode 4799 ({meaning('4799')}) on {s.dc_host}: account '{acct}' enumerated "
            f"{to_int(row.get('unique_groups'), len(groups))} security groups ({join_capped(groups, s.max_list)}) "
            f"in {count} events {_window(row)}."
            + (f" Account tags: {', '.join(tags)}." if tags else ""),
        ],
    )


def _parse_roast(det, row, s, inv):
    acct = norm_account(first(row.get("Account_Name")))
    if not is_real_account(acct):
        return None
    services = [norm_account(x) for x in as_list(row.get("services"))]
    ips = {norm_ip(x) for x in as_list(row.get("client_ips")) if norm_ip(x)}
    etypes = as_list(row.get("etypes")) or (["0x17"] if det.id == "kerberoast_rc4" else [])
    count = to_int(row.get("count"))
    svc_notes = []
    for svc in services:
        tags = inv.account_tags(svc)
        if tags:
            svc_notes.append(f"{svc} ({', '.join(tags)})")
    lines = [
        f"EventCode 4769 ({meaning('4769')}) on {s.dc_host}: account '{acct}' requested {count} service "
        f"ticket(s) for {len(services)} service(s) ({join_capped(services, s.max_list)}) {_window(row)}.",
    ]
    if etypes:
        lines.append("Ticket encryption: " + "; ".join(f"{e} = {etype(e)}" for e in etypes) + ".")
    if ips:
        lines.append(f"Requests came from client address(es): {join_capped(sorted(ips), s.max_list)}.")
    if svc_notes:
        lines.append("Targeted services with inventory tags: " + "; ".join(svc_notes) + ".")
    if det.id == "honey_spn":
        lines.append("The requested service is a HONEY SPN: a decoy with no legitimate use, so any request is hostile.")
    return dict(
        actor=acct, accounts={acct}, ips=ips, targets=services, count=count,
        facts={"unique_services": to_int(row.get("unique_services"), len(services)), "etypes": etypes},
        evidence=lines,
    )


def _parse_asrep(det, row, s, inv):
    src = norm_ip(first(row.get("Client_Address")))
    if not is_real_ip(src):
        return None
    targets = [norm_account(x) for x in as_list(row.get("targets")) if is_real_account(x)]
    etypes = as_list(row.get("etypes"))
    count = to_int(row.get("count"))
    lines = [
        f"EventCode 4768 ({meaning('4768')}) on {s.dc_host}: {count} TGT request(s) with pre-authentication "
        f"DISABLED (Pre_Authentication_Type=0) from {src}, for account(s) {join_capped(targets, s.max_list)} "
        f"{_window(row)}. With pre-auth off, the DC returns an AS-REP that an unauthenticated attacker can crack offline.",
        f"Source {src} context: {inv.describe_ip(src)}.",
    ]
    if etypes:
        lines.append("Ticket encryption: " + "; ".join(f"{e} = {etype(e)}" for e in etypes) + ".")
    svc_notes = []
    for acct in targets:
        tags = inv.account_tags(acct)
        if tags:
            svc_notes.append(f"{acct} ({', '.join(tags)})")
    if svc_notes:
        lines.append("Targeted accounts with inventory tags: " + "; ".join(svc_notes) + ".")
    return dict(
        actor=src, ips={src}, targets=targets, count=count,
        facts={"targets": targets, "etypes": etypes},
        evidence=lines,
    )


def _cn(val):
    """'CN=svc_helpdesk,CN=Users,DC=lab,DC=local' -> 'svc_helpdesk'."""
    v = str(val)
    if v.upper().startswith("CN="):
        return v[3:].split(",", 1)[0]
    return v


def _parse_privadd(det, row, s, inv):
    group = first(row.get("Group_Name")) or "a privileged group"
    members, subjects = [], []
    for v in as_list(row.get("names")):
        if v.upper().startswith("CN="):
            members.append(norm_account(_cn(v)))
        elif v.endswith("$"):
            subjects.append(v)              # the account that made the change (often SYSTEM = DC01$)
        else:
            members.append(norm_account(v))
    members = dedupe([m for m in members if m and is_real_account(m)])
    if not members:
        return None
    count = to_int(row.get("count"))
    code = first(row.get("codes")) or det.event_code
    by = (", performed by " + ", ".join(dedupe(subjects))) if subjects else ""
    lines = [
        f"EventCode {code} ({meaning(code)}) on {s.dc_host}: account(s) {join_capped(members, s.max_list)} "
        f"added to the privileged group '{group}'{by} {_window(row)}. Membership in {group} grants "
        f"domain-dominance rights, so a new or unexpected member here is a persistence / privilege-escalation signal.",
    ]
    tagnotes = []
    for m in members:
        tags = inv.account_tags(m)
        if tags:
            tagnotes.append(f"{m} ({', '.join(tags)})")
    if tagnotes:
        lines.append("Added accounts with inventory tags: " + "; ".join(tagnotes) + ".")
    return dict(
        actor=members[0], accounts=set(members), targets=[group], count=count,
        facts={"group": group, "members": members},
        evidence=lines,
    )


def _parse_pth(det, row, s, inv):
    src = norm_ip(first(row.get("Source_Network_Address")))
    if not is_real_ip(src):
        return None
    accts = [norm_account(x) for x in as_list(row.get("targets")) if is_real_account(x)]
    if not accts:
        return None
    count = to_int(row.get("count"))
    tagnotes = []
    for a in accts:
        t = inv.account_tags(a)
        if t:
            tagnotes.append(f"{a} ({', '.join(t)})")
    lines = [
        f"EventCode 4624 ({meaning('4624')}) on {s.dc_host}: {count} NTLM network logon(s) "
        f"(Logon_Type=3, Authentication_Package=NTLM) from {src} for account(s) "
        f"{join_capped(accts, s.max_list)} {_window(row)}. In an Active Directory domain, interactive and "
        f"service logons normally use Kerberos; NTLM authentication to the DC from a workstation is the "
        f"Pass-the-Hash pattern, where a stolen password hash is replayed without the plaintext password.",
        f"Source {src} context: {inv.describe_ip(src)}.",
    ]
    if tagnotes:
        lines.append("Accounts authenticated via NTLM with inventory tags: " + "; ".join(tagnotes) + ".")
    return dict(
        actor=src, ips={src}, targets=accts, count=count,
        facts={"accounts": accts},
        evidence=lines,
    )


def _parse_dcsync(det, row, s, inv):
    acct = norm_account(first(row.get("Account_Name")))
    if not is_real_account(acct):
        return None
    count = to_int(row.get("count"))
    return dict(
        actor=acct, accounts={acct}, targets=["domain naming context"], count=count, facts={},
        evidence=[
            f"EventCode 4662 ({meaning('4662')}) on {s.dc_host}: account '{acct}' exercised directory "
            f"replication rights (DS-Replication-Get-Changes GUIDs) {count} time(s) {_window(row)}. "
            f"A user account, not a domain controller, requested replication: this is the DCSync pattern "
            f"used to pull every password hash, including krbtgt.",
        ],
    )


PARSERS: Dict[str, Callable] = {
    "password_spray": _parse_spray,
    "brute_force": _parse_brute,
    "ad_enumeration": _parse_enum,
    "kerberoast_rc4": _parse_roast,
    "kerberoast_fanout": _parse_roast,
    "honey_spn": _parse_roast,
    "asrep_roast": _parse_asrep,
    "pass_the_hash": _parse_pth,
    "privileged_group_add": _parse_privadd,
    "dcsync": _parse_dcsync,
}


def build_alert(det: Detection, row, alert_id: str, s: Settings, inv: Inventory) -> Optional[Alert]:
    parsed = PARSERS[det.id](det, row, s, inv)
    if not parsed or not parsed.get("actor"):
        return None
    f, l = _times(row)
    return Alert(
        id=alert_id, detection=det, actor_type=det.actor_type, actor=parsed["actor"],
        first_seen=f, last_seen=l, count=parsed.get("count", 0),
        facts=parsed.get("facts", {}), evidence=parsed.get("evidence", []),
        accounts=set(parsed.get("accounts", set())), ips=set(parsed.get("ips", set())),
        targets=list(parsed.get("targets", [])),
    )
