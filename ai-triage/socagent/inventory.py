"""Asset and identity inventory: the ground truth the agent reasons with.

A real SOC pulls this from a CMDB and the identity system. In the lab it is a
JSON file (inventory.json) so it can be edited without touching code.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from .util import is_real_ip, norm_account, norm_ip


@dataclass
class Asset:
    ip: str
    name: str
    role: str
    criticality: str = "unknown"
    infrastructure: bool = False       # servers whose IP must not link unrelated alerts
    authorized_scanner: bool = False


@dataclass
class Inventory:
    assets: Dict[str, Asset] = field(default_factory=dict)
    privileged_accounts: Set[str] = field(default_factory=set)
    service_accounts: Set[str] = field(default_factory=set)
    honey_accounts: Set[str] = field(default_factory=set)
    honey_spns: Set[str] = field(default_factory=set)

    @classmethod
    def load(cls, path: str) -> "Inventory":
        with open(path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        inv = cls()
        for ip, a in raw.get("assets", {}).items():
            inv.assets[norm_ip(ip)] = Asset(
                ip=norm_ip(ip),
                name=a.get("name", ip),
                role=a.get("role", "unknown"),
                criticality=a.get("criticality", "unknown"),
                infrastructure=bool(a.get("infrastructure", False)),
                authorized_scanner=bool(a.get("authorized_scanner", False)),
            )
        ids = raw.get("identities", {})
        norm = lambda xs: {norm_account(x) for x in xs}  # noqa: E731
        inv.privileged_accounts = norm(ids.get("privileged_accounts", []))
        inv.service_accounts = norm(ids.get("service_accounts", []))
        inv.honey_accounts = norm(ids.get("honey_accounts", []))
        inv.honey_spns = norm(ids.get("honey_spns", []))
        return inv

    def asset(self, ip: str) -> Optional[Asset]:
        return self.assets.get(norm_ip(ip))

    def describe_ip(self, ip: str) -> str:
        a = self.asset(ip)
        if not a:
            return "UNKNOWN host - not in asset inventory"
        text = f"{a.name} - {a.role} (criticality: {a.criticality})"
        if a.authorized_scanner:
            text += " [listed as authorized scanner]"
        return text

    def linkable_ip(self, ip: str) -> bool:
        """An IP can tie alerts together unless it is shared infrastructure."""
        if not is_real_ip(ip):
            return False
        a = self.asset(ip)
        return not (a and a.infrastructure)

    def account_tags(self, account: str) -> List[str]:
        n = norm_account(account)
        tags = []
        if n in self.privileged_accounts:
            tags.append("privileged")
        if n in self.service_accounts:
            tags.append("service account")
        if n in self.honey_accounts or n in self.honey_spns:
            tags.append("HONEY (decoy, no legitimate use)")
        return tags
