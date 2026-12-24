"""Correlation: group alerts that share an actor into one case.

A real intrusion is a chain, not a list of unrelated alerts:
    spray from an IP -> a sprayed account logs in -> that account enumerates
    AD -> roasts service accounts -> runs DCSync.
Alerts are linked through actor keys (account or source IP). Enrichment adds
links the detections alone cannot see: the IPs an account authenticated from,
and accounts whose password was sprayed successfully from an IP.

Victims are never used as links. Twenty sprayed accounts are targets, not
twenty attackers, and linking on them would merge unrelated activity.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from .detections import Alert, Technique
from .enrichment import AccountContext, Enricher, IpContext
from .inventory import Inventory


class _UnionFind:
    def __init__(self):
        self.parent: Dict[str, str] = {}

    def find(self, x: str) -> str:
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[max(ra, rb)] = min(ra, rb)


@dataclass
class Case:
    id: str
    alerts: List[Alert]
    accounts: Set[str] = field(default_factory=set)
    ips: Set[str] = field(default_factory=set)
    compromised: Set[str] = field(default_factory=set)
    account_ctx: Dict[str, AccountContext] = field(default_factory=dict)
    ip_ctx: Dict[str, IpContext] = field(default_factory=dict)
    links: List[str] = field(default_factory=list)       # human-readable reasons alerts were joined

    @property
    def techniques(self) -> List[Technique]:
        seen, out = set(), []
        for a in self.alerts:
            t = a.detection.technique
            if t.id not in seen:
                seen.add(t.id)
                out.append(t)
        return out

    @property
    def detection_ids(self) -> List[str]:
        return sorted({a.detection.id for a in self.alerts})

    @property
    def stages(self) -> List[int]:
        return sorted({a.detection.stage for a in self.alerts})

    @property
    def is_campaign(self) -> bool:
        return len(self.techniques) >= 2

    @property
    def first_seen(self) -> Optional[float]:
        vals = [a.first_seen for a in self.alerts if a.first_seen is not None]
        return min(vals) if vals else None

    @property
    def last_seen(self) -> Optional[float]:
        vals = [a.last_seen for a in self.alerts if a.last_seen is not None]
        return max(vals) if vals else None

    @property
    def primary_actor(self) -> str:
        if self.accounts:
            return sorted(self.accounts)[0]
        return sorted(self.ips)[0] if self.ips else "unknown"


def correlate(alerts: List[Alert], enricher: Enricher, inv: Inventory, run_tag: str) -> List[Case]:
    uf = _UnionFind()
    link_notes: Dict[str, List[str]] = {}
    baseline_codes: Dict[str, Set[str]] = {}

    for a in alerts:
        for acct in a.accounts:
            baseline_codes.setdefault(acct, set()).add(a.detection.event_code)

    def note(key: str, text: str) -> None:
        link_notes.setdefault(key, []).append(text)

    for a in alerts:
        node = f"alert:{a.id}"
        uf.find(node)
        for acct in a.accounts:
            uf.union(node, f"acct:{acct}")
            ctx = enricher.account(acct, baseline_codes.get(acct, ()))
            for ip, _n in ctx.source_ips:
                if inv.linkable_ip(ip):
                    uf.union(f"acct:{acct}", f"ip:{ip}")
                    note(f"acct:{acct}", f"account '{acct}' authenticated from {ip}")
        for ip in a.ips:
            if not inv.linkable_ip(ip):
                continue
            uf.union(node, f"ip:{ip}")
            if a.actor_type == "ip":
                ictx = enricher.ip(ip)
                for acct in ictx.compromised:
                    uf.union(f"ip:{ip}", f"acct:{acct}")
                    note(f"ip:{ip}", f"'{acct}' was sprayed from {ip} and then logged on successfully")

    groups: Dict[str, List[Alert]] = {}
    for a in alerts:
        groups.setdefault(uf.find(f"alert:{a.id}"), []).append(a)

    cases: List[Case] = []
    for n, (root, members) in enumerate(
        sorted(groups.items(), key=lambda kv: min((x.first_seen or 0) for x in kv[1])), start=1
    ):
        members.sort(key=lambda x: (x.detection.stage, x.first_seen or 0))
        case = Case(id=f"CASE-{run_tag}-{n:02d}", alerts=members)
        for a in members:
            case.accounts |= a.accounts
            case.ips |= {ip for ip in a.ips if inv.linkable_ip(ip)}
        for ip in sorted(case.ips):
            if any(x.actor_type == "ip" and ip in x.ips for x in members):
                ictx = enricher.ip(ip)
                case.ip_ctx[ip] = ictx
                case.compromised |= set(ictx.compromised)
        for acct in sorted(case.accounts | case.compromised):
            case.account_ctx[acct] = enricher.account(acct, baseline_codes.get(acct, ()))
        keys = {f"acct:{x}" for x in case.accounts | case.compromised} | {f"ip:{x}" for x in case.ips}
        for k in sorted(keys):
            for text in link_notes.get(k, []):
                if text not in case.links:
                    case.links.append(text)
        cases.append(case)
    return cases
