"""Splunk access: live REST client, plus replay and record wrappers.

Every search has a stable name (e.g. 'detect.kerberoast_rc4' or
'enrich.account.sources.jsmith'). Replay mode reads results from
<dir>/<name>.json instead of Splunk, so the whole agent can run offline
and the tests are repeatable. Record mode runs live and saves each result.
"""

from __future__ import annotations

import base64
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, List

from .config import Settings
from .util import safe_filename

Row = Dict[str, object]


class SplunkError(RuntimeError):
    pass


class SplunkClient:
    def __init__(self, settings: Settings, retries: int = 2):
        if not settings.splunk_pass:
            raise SplunkError("Set SPLUNK_PASS in your environment first:  export SPLUNK_PASS='...'")
        self.s = settings
        self.retries = retries
        self._ctx = self._tls_context()
        token = f"{settings.splunk_user}:{settings.splunk_pass}".encode()
        self._auth = "Basic " + base64.b64encode(token).decode()

    def _tls_context(self) -> ssl.SSLContext:
        if self.s.splunk_ca_bundle:
            return ssl.create_default_context(cafile=self.s.splunk_ca_bundle)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        print("[!] TLS verification is off (lab self-signed cert). Set SPLUNK_CA_BUNDLE to verify.",
              file=sys.stderr)
        return ctx

    def search(self, name: str, spl: str) -> List[Row]:
        data = urllib.parse.urlencode({
            "search": spl,
            "exec_mode": "oneshot",
            "output_mode": "json",
            "count": 0,          # oneshot returns only 100 rows unless told otherwise
        }).encode()
        req = urllib.request.Request(
            f"{self.s.splunk_url}/services/search/jobs",
            data=data,
            headers={"Authorization": self._auth},
        )
        last_err: Exception = SplunkError("unknown error")
        for attempt in range(self.retries + 1):
            try:
                with urllib.request.urlopen(req, context=self._ctx, timeout=self.s.http_timeout) as r:
                    return json.loads(r.read()).get("results", [])
            except urllib.error.HTTPError as e:
                if e.code in (401, 403):
                    raise SplunkError(f"Splunk rejected the credentials (HTTP {e.code}).") from e
                if e.code == 400:
                    body = e.read().decode(errors="replace")[:300]
                    raise SplunkError(f"Splunk rejected the search '{name}': {body}") from e
                last_err = e
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                last_err = e
            if attempt < self.retries:
                time.sleep(2 ** attempt)
        raise SplunkError(f"Search '{name}' failed after {self.retries + 1} attempts: {last_err}")

    def check(self) -> str:
        rows = self.search("health", f"search index={self.s.index} earliest=-24h | head 1 | stats count")
        return f"Splunk reachable at {self.s.splunk_url}; index '{self.s.index}' returned {rows}"


class ReplayClient:
    """Serves recorded results. A search with no recording returns no rows."""

    def __init__(self, directory: str):
        if not os.path.isdir(directory):
            raise SplunkError(f"Replay directory not found: {directory}")
        self.dir = directory
        self.missing: List[str] = []

    def search(self, name: str, spl: str) -> List[Row]:
        path = os.path.join(self.dir, safe_filename(name) + ".json")
        if not os.path.exists(path):
            self.missing.append(name)
            return []
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data.get("results", data) if isinstance(data, dict) else data

    def check(self) -> str:
        n = len([f for f in os.listdir(self.dir) if f.endswith(".json")])
        return f"Replay mode: {n} recorded searches in {self.dir}"


class RecordingClient:
    """Runs searches live and saves each result for later replay."""

    def __init__(self, live: SplunkClient, directory: str):
        self.live = live
        self.dir = directory
        os.makedirs(directory, exist_ok=True)

    def search(self, name: str, spl: str) -> List[Row]:
        rows = self.live.search(name, spl)
        path = os.path.join(self.dir, safe_filename(name) + ".json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"name": name, "spl": spl, "results": rows}, fh, indent=2)
        return rows

    def check(self) -> str:
        return self.live.check() + f" (recording to {self.dir})"
