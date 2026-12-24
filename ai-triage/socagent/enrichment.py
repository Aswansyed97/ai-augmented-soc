"""Enrichment: the pivots an analyst runs before deciding anything.

For an account: what else did it do in the last 24h, where did it log in
from, and has it ever done this before?
For a source IP: which accounts did it hit, did any logon SUCCEED, and has
this IP been seen before?

The 'did any logon succeed' pivot ignores ANONYMOUS LOGON. In this lab three
4624 events from the attacker looked like a breach and were all null-session
noise (triage-walkthroughs/02-false-positive-anonymous-logon.md).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

from .config import Settings
from .events import ACCOUNT_PROFILE_CODES
from .inventory import Inventory
from .util import first, is_real_account, is_real_ip, norm_account, norm_ip, spl_quote, to_float, to_int


@dataclass
class EventStat:
    code: str
    count: int
    first_seen: Optional[float]
    last_seen: Optional[float]


@dataclass
class AccountContext:
    account: str
    tags: List[str]
    activity: List[EventStat] = field(default_factory=list)
    source_ips: List[Tuple[str, int]] = field(default_factory=list)
    baseline: Dict[str, int] = field(default_factory=dict)   # event code -> count in prior window


@dataclass
class LogonResult:
    account: str
    logon_type: str
    count: int
    first_seen: Optional[float]


@dataclass
class IpContext:
    ip: str
    description: str
    failed: Dict[str, int] = field(default_factory=dict)       # account -> failures
    successes: List[LogonResult] = field(default_factory=list)  # real accounts only
    anonymous_successes: int = 0
    baseline_events: int = 0

    @property
    def compromised(self) -> List[str]:
        """Accounts that failed AND then succeeded from this source."""
        return sorted({r.account for r in self.successes if r.account in self.failed})


def _account_clause(acct: str) -> str:
    return f"(Account_Name={spl_quote(acct)} OR Account_Name={spl_quote(acct + '@*')})"


def _ip_clause(ip: str) -> str:
    q = spl_quote(ip)
    q6 = spl_quote("::ffff:" + ip)
    return f"(src={q} OR Source_Network_Address={q} OR Client_Address={q} OR Client_Address={q6})"


class Enricher:
    def __init__(self, client, settings: Settings, inventory: Inventory):
        self.client = client
        self.s = settings
        self.inv = inventory
        self._accounts: Dict[str, AccountContext] = {}
        self._ips: Dict[str, IpContext] = {}

    def _base(self, window: str, latest: str = "") -> str:
        latest_part = f" latest={latest}" if latest else ""
        return f"search index={self.s.index} host={spl_quote(self.s.dc_host)} earliest={window}{latest_part}"

    def account(self, acct: str, baseline_codes: Iterable[str] = ()) -> AccountContext:
        acct = norm_account(acct)
        if acct in self._accounts:
            return self._accounts[acct]
        ctx = AccountContext(account=acct, tags=self.inv.account_tags(acct))
        codes = ",".join(ACCOUNT_PROFILE_CODES)

        rows = self.client.search(
            f"enrich.account.activity.{acct}",
            f"{self._base(self.s.context_window)} {_account_clause(acct)} EventCode IN ({codes})\n"
            f"| stats count min(_time) as first_seen max(_time) as last_seen by EventCode",
        )
        ctx.activity = sorted(
            (EventStat(first(r.get("EventCode")), to_int(r.get("count")),
                       to_float(r.get("first_seen")), to_float(r.get("last_seen"))) for r in rows),
            key=lambda e: e.code,
        )

        rows = self.client.search(
            f"enrich.account.sources.{acct}",
            f"{self._base(self.s.context_window)} {_account_clause(acct)} EventCode IN (4624,4625,4768,4769)\n"
            f'| eval ip=coalesce(Source_Network_Address, Client_Address, src)\n'
            f'| eval ip=replace(ip, "^::ffff:", "")\n'
            f'| where isnotnull(ip) AND ip!="-" AND ip!="::1" AND ip!="127.0.0.1"\n'
            f"| stats count by ip",
        )
        ips = [(norm_ip(first(r.get("ip"))), to_int(r.get("count"))) for r in rows]
        ctx.source_ips = sorted([x for x in ips if is_real_ip(x[0])], key=lambda x: -x[1])

        codes_b = sorted({str(c) for c in baseline_codes})
        if codes_b:
            rows = self.client.search(
                f"enrich.account.baseline.{acct}",
                f"{self._base(self.s.baseline_window, self.s.lookback)} {_account_clause(acct)} "
                f"EventCode IN ({','.join(codes_b)})\n| stats count by EventCode",
            )
            got = {first(r.get("EventCode")): to_int(r.get("count")) for r in rows}
            ctx.baseline = {c: got.get(c, 0) for c in codes_b}

        self._accounts[acct] = ctx
        return ctx

    def ip(self, ip: str) -> IpContext:
        ip = norm_ip(ip)
        if ip in self._ips:
            return self._ips[ip]
        ctx = IpContext(ip=ip, description=self.inv.describe_ip(ip))

        rows = self.client.search(
            f"enrich.ip.logons.{ip}",
            f"{self._base(self.s.context_window)} EventCode IN (4624,4625) {_ip_clause(ip)}\n"
            f'| eval acct=mvfilter(Account_Name!="-")\n'
            f'| fillnull value="-" Logon_Type\n'
            f"| stats count min(_time) as first_seen by EventCode, acct, Logon_Type",
        )
        for r in rows:
            code = first(r.get("EventCode"))
            raw = first(r.get("acct"))
            acct = norm_account(raw)
            n = to_int(r.get("count"))
            if code == "4625" and is_real_account(acct):
                ctx.failed[acct] = ctx.failed.get(acct, 0) + n
            elif code == "4624":
                if acct == "anonymous logon":
                    ctx.anonymous_successes += n
                elif is_real_account(acct):
                    ctx.successes.append(LogonResult(acct, first(r.get("Logon_Type"), "-"), n,
                                                     to_float(r.get("first_seen"))))

        rows = self.client.search(
            f"enrich.ip.baseline.{ip}",
            f"{self._base(self.s.baseline_window, self.s.lookback)} EventCode IN (4624,4625) {_ip_clause(ip)}\n"
            f"| stats count",
        )
        ctx.baseline_events = to_int(rows[0].get("count")) if rows else 0

        self._ips[ip] = ctx
        return ctx
