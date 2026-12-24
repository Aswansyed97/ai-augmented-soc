"""Small helpers: normalization, safe quoting, formatting.

Every value that comes out of a Windows event log is attacker-influenced.
An attacker chooses their own account names, workstation names and SPNs.
That matters twice here:
  - values pasted into SPL must be quoted, or a crafted name can rewrite the search
  - values pasted into the LLM prompt must be sanitized, or a crafted name can
    carry instructions to the model (prompt injection through log data)
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Iterable, List, Optional, Tuple

JUNK_ACCOUNTS = {
    "", "-", "anonymous logon", "system", "local service", "network service",
}
JUNK_IPS = {"", "-", "::1", "127.0.0.1", "0.0.0.0", "unknown"}

_FIELD_MAX = 80
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def as_list(value: Any) -> List[str]:
    """Splunk returns multivalue fields as JSON lists, single values as strings."""
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value if v is not None and str(v) != ""]
    text = str(value)
    if "\n" in text:
        return [v for v in text.split("\n") if v]
    return [text] if text else []


def first(value: Any, default: str = "") -> str:
    items = as_list(value)
    return items[0] if items else default


def norm_account(name: Any) -> str:
    """'LAB\\jsmith', 'jsmith@LAB.LOCAL' and 'JSmith' all become 'jsmith'."""
    if name is None:
        return ""
    text = str(name).strip()
    if "\\" in text:
        text = text.split("\\", 1)[1]
    if "@" in text:
        text = text.split("@", 1)[0]
    return text.lower()


def is_real_account(name: Any) -> bool:
    """False for null sessions, built-in service identities and machine accounts."""
    n = norm_account(name)
    return n not in JUNK_ACCOUNTS and not n.endswith("$")


def norm_ip(ip: Any) -> str:
    """4769 reports '::ffff:192.168.56.50'; everything else reports '192.168.56.50'."""
    text = str(ip or "").strip()
    if text.lower().startswith("::ffff:"):
        text = text[7:]
    return text


def is_real_ip(ip: Any) -> bool:
    return norm_ip(ip).lower() not in JUNK_IPS


def to_int(value: Any, default: int = 0) -> int:
    try:
        return int(float(first(value) if isinstance(value, list) else value))
    except (TypeError, ValueError):
        return default


def to_float(value: Any) -> Optional[float]:
    try:
        return float(first(value) if isinstance(value, list) else value)
    except (TypeError, ValueError):
        return None


def fmt_ts(epoch: Optional[float]) -> str:
    if epoch is None:
        return "unknown"
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def spl_quote(value: str) -> str:
    """Quote a value for an SPL search term so it cannot break out of the string."""
    escaped = str(value).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def sanitize(value: Any, limit: int = _FIELD_MAX) -> str:
    """Make a log-derived value safe to show the model: one line, bounded, no control chars."""
    text = _CONTROL.sub(" ", str(value))
    text = text.replace("`", "'").strip()
    if len(text) > limit:
        text = text[: limit - 3] + "..."
    return text


def cap_list(items: Iterable[str], limit: int) -> Tuple[List[str], int]:
    items = list(items)
    return items[:limit], max(0, len(items) - limit)


def join_capped(items: Iterable[str], limit: int) -> str:
    shown, extra = cap_list([sanitize(i) for i in items], limit)
    text = ", ".join(shown) if shown else "none"
    return text + (f" (+{extra} more)" if extra else "")


def dedupe(items: Iterable[str]) -> List[str]:
    seen, out = set(), []
    for item in items:
        key = item.strip().lower()
        if key and key not in seen:
            seen.add(key)
            out.append(item.strip())
    return out


def safe_filename(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("_") or "query"
