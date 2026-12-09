"""Known-vulnerability lookup for rule S5: NVD CVE API 2.0 by CPE, cached, rate limited.

The declared CPE (CycloneDX ``cpe``, 2.2 URI or 2.3 formatted string) is sent as a
``virtualMatchString``, so CVEs whose configurations name a version range that contains the declared
version are returned as well. Answers are cached per CPE in the cache directory; without a client the
lookup is cache-only and never touches the network. Endpoint, interval and page size live in
``data/rules.json`` ("nvd").
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.error
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, unquote

from triadbom.fetch import FetchError, PoliteClient

_FIELDS_23 = 11  # part, vendor, product, version, update, edition, language, sw_edition, target_sw, target_hw, other


def cpe23(cpe: str) -> str | None:
    """A CPE 2.3 formatted string for a 2.2 URI (``cpe:/a:vendor:product:version``) or 2.3 input."""
    cpe = cpe.strip()
    if cpe.startswith("cpe:2.3:"):
        parts = cpe[8:].split(":")
        return cpe if len(parts) == _FIELDS_23 else None
    if not cpe.startswith("cpe:/"):
        return None
    parts = [unquote(p) for p in cpe[5:].split(":")]
    if len(parts) < 3 or parts[0] not in ("a", "o", "h") or not all(parts[1:3]):
        return None
    parts = [re.sub(r"([^A-Za-z0-9._\-])", r"\\\1", p) or "*" for p in parts][:7]
    return "cpe:2.3:" + ":".join(parts + ["*"] * (_FIELDS_23 - len(parts)))


class NvdLookup:
    def __init__(self, cfg: dict, cache: Path, client: PoliteClient | None = None,
                 now=lambda: datetime.now(timezone.utc)):
        self.cfg, self.cache, self.client, self._now = cfg, cache, client, now
        if client is not None:
            client.interval_s = max(client.interval_s, cfg["min_interval_s"])

    def _path(self, cpe: str) -> Path:
        return self.cache / f"{hashlib.sha256(cpe.encode()).hexdigest()[:24]}.json"

    def url(self, cpe: str) -> str:
        return f"{self.cfg['url']}?virtualMatchString={quote(cpe, safe=':*')}&resultsPerPage={self.cfg['results_per_page']}"

    def lookup(self, cpe: str) -> dict | None:
        """{"cpe", "total", "ids", "fetched_at"} or None when not cached and no client is available.

        Raises FetchError when the service refuses or fails (the caller reports UNVERIFIABLE).
        """
        path = self._path(cpe)
        if path.exists():
            cached = json.loads(path.read_text(encoding="utf-8"))
            if cached.get("cpe") == cpe:
                return cached
        if self.client is None:
            return None
        last: Exception | None = None
        for attempt in range(self.cfg["retries"] + 1):
            try:
                body = json.loads(self.client.get_bytes(self.url(cpe)))
                break
            except (urllib.error.HTTPError, urllib.error.URLError, OSError, json.JSONDecodeError) as exc:
                last = exc
                if attempt < self.cfg["retries"]:
                    time.sleep(self.cfg["retry_wait_s"])
        else:
            raise FetchError(f"NVD lookup failed for {cpe}: {last}")
        record = {"cpe": cpe, "total": int(body.get("totalResults", 0)),
                  "ids": [v["cve"]["id"] for v in body.get("vulnerabilities", []) if "cve" in v],
                  "fetched_at": self._now().strftime("%Y-%m-%dT%H:%M:%SZ")}
        self.cache.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(record) + "\n", encoding="utf-8")
        return record
