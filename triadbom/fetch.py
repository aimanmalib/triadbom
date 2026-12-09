"""Polite HTTP client for public artefacts: fixed research User-Agent, robots.txt, per-host rate limit.

No owner names, e-mail addresses or domains are ever sent. Every download is verified against
an expected SHA-256 before use and deleted on mismatch.
"""

from __future__ import annotations

import hashlib
import os
import time
import urllib.error
import urllib.request
import urllib.robotparser
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

USER_AGENT = "TriadBOM/0.1 (research)"
DEFAULT_INTERVAL_S = 1.0


class FetchError(RuntimeError):
    pass


def cache_dir() -> Path:
    """Working cache outside the repository (``TRIADBOM_CACHE`` overrides)."""
    return Path(os.environ.get("TRIADBOM_CACHE", Path.home() / ".cache" / "triadbom"))


class PoliteClient:
    def __init__(self, interval_s: float = DEFAULT_INTERVAL_S,
                 opener: Callable[..., object] | None = None,
                 clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep,
                 timeout_s: float = 60.0):
        self.interval_s = interval_s
        self._open = opener or urllib.request.urlopen
        self._clock, self._sleep, self.timeout_s = clock, sleep, timeout_s
        self._last: dict[str, float] = {}
        self._robots: dict[str, urllib.robotparser.RobotFileParser] = {}

    def _wait(self, host: str) -> None:
        last = self._last.get(host)
        if last is not None:
            gap = self._clock() - last
            if gap < self.interval_s:
                self._sleep(self.interval_s - gap)
        self._last[host] = self._clock()

    def _request(self, url: str):
        host = urlsplit(url).netloc
        self._wait(host)
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        return self._open(req, timeout=self.timeout_s)

    def allowed(self, url: str) -> bool:
        parts = urlsplit(url)
        host = parts.netloc
        if host not in self._robots:
            parser = urllib.robotparser.RobotFileParser()
            try:
                with self._request(f"{parts.scheme}://{host}/robots.txt") as resp:
                    parser.parse(resp.read().decode("utf-8", "replace").splitlines())
            except urllib.error.HTTPError as exc:
                # RFC 9309: 4xx = no policy published (allow); 5xx = unreachable (disallow).
                if exc.code in (401, 403) or exc.code >= 500:
                    parser.disallow_all = True
                else:
                    parser.allow_all = True
            self._robots[host] = parser
        return self._robots[host].can_fetch(USER_AGENT, url)

    def get_bytes(self, url: str) -> bytes:
        if not self.allowed(url):
            raise FetchError(f"robots.txt disallows {url}")
        with self._request(url) as resp:
            return resp.read()

    def download(self, url: str, dest: Path, sha256: str) -> Path:
        """Stream ``url`` to ``dest`` and verify its SHA-256; a mismatch deletes the file."""
        if not self.allowed(url):
            raise FetchError(f"robots.txt disallows {url}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        part = dest.with_name(dest.name + ".part")
        digest = hashlib.sha256()
        with self._request(url) as resp, open(part, "wb") as out:
            while block := resp.read(1 << 20):
                digest.update(block)
                out.write(block)
        if digest.hexdigest() != sha256.lower():
            part.unlink(missing_ok=True)
            raise FetchError(f"sha256 mismatch for {url}")
        part.replace(dest)
        return dest
