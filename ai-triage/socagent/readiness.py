"""Lab readiness check (--check): is every machine actually feeding the agent?

  - Splunk: reachable, credentials work
  - DC01: forwarder is sending, and recently
  - each event code the detections depend on is arriving (with the auditpol fix if not)
  - each inventory host (Kali, etc.) shows up in the logs
"""

from __future__ import annotations

import time
from typing import List

from .config import Settings
from .events import meaning
from .inventory import Inventory
from .util import first, spl_quote, to_float, to_int

# event code -> (detections that need it, auditpol subcategory that produces it)
REQUIRED = {
    "4625": ("password_spray, brute_force", "Logon", "failure"),
    "4624": ("spray-success enrichment", "Logon", "success"),
    "4799": ("ad_enumeration", "Security Group Management", "success"),
    "4768": ("asrep_roast", "Kerberos Authentication Service", "success"),
    "4769": ("kerberoast_rc4, kerberoast_fanout, honey_spn", "Kerberos Service Ticket Operations", "success"),
    "4662": ("dcsync", "Directory Service Access", "success"),
    "4728": ("privileged_group_add", "Security Group Management", "success"),
}


def check_lab(client, s: Settings, inv: Inventory) -> List[str]:
    out: List[str] = []
    dc = spl_quote(s.dc_host)

    rows = client.search("check.hosts", f"search index={s.index} earliest=-24h | stats count max(_time) as last by host")
    if not rows:
        out.append(f"[!] index '{s.index}' has no events in the last 24h. Is the Universal Forwarder on {s.dc_host} running?")
        return out
    out.append(f"[+] Splunk reachable at {s.splunk_url}, index '{s.index}'")
    now = time.time()
    dc_seen = False
    for r in rows:
        host = first(r.get("host"))
        last = to_float(r.get("last"))
        age = f"{int((now - last) / 60)} min ago" if last else "unknown"
        mark = "+"
        if host.lower() == s.dc_host.lower():
            dc_seen = True
            if last and now - last > 15 * 60:
                mark = "!"
                age += " (stale: check the forwarder service on the DC)"
        out.append(f"    [{mark}] host {host}: {to_int(r.get('count'))} events, last {age}")
    if not dc_seen:
        out.append(f"[!] No events from host {s.dc_host}. Check DC_HOST matches the host name Splunk shows.")
        return out

    codes = ",".join(REQUIRED)
    rows = client.search("check.eventcodes",
                         f"search index={s.index} host={dc} earliest=-24h EventCode IN ({codes}) | stats count by EventCode")
    got = {first(r.get("EventCode")): to_int(r.get("count")) for r in rows}
    out.append(f"[*] Event codes from {s.dc_host} (last 24h):")
    for code, (dets, sub, kind) in REQUIRED.items():
        n = got.get(code, 0)
        if n:
            out.append(f"    [+] {code} {meaning(code)}: {n}  -> feeds {dets}")
        else:
            out.append(f"    [!] {code} {meaning(code)}: none -> {dets} cannot fire. Either nothing happened, or "
                       f"auditing is off. On {s.dc_host} (admin PowerShell):")
            out.append(f'        auditpol /set /subcategory:"{sub}" /{kind}:enable')

    for ip, asset in sorted(inv.assets.items()):
        if asset.infrastructure:
            continue
        q, q6 = spl_quote(ip), spl_quote("::ffff:" + ip)
        rows = client.search(f"check.asset.{ip}",
                             f"search index={s.index} host={dc} earliest=-24h "
                             f"(src={q} OR Source_Network_Address={q} OR Client_Address={q} OR Client_Address={q6}) "
                             f"| stats count")
        n = to_int(rows[0].get("count")) if rows else 0
        mark = "+" if n else "-"
        note = "" if n else " (normal if you haven't attacked from it in the last 24h)"
        out.append(f"[{mark}] {asset.name} ({ip}) appears in {n} {s.dc_host} events{note}")
    return out
