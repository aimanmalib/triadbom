"""Polite HTTP client for public artefacts: fixed research User-Agent, robots.txt, per-host rate limit.

No owner names, e-mail addresses or domains are ever sent. Every download is verified against
an expected SHA-256 before use and deleted on mismatch.

GitHub release assets (``https://github.com/<owner>/<repo>/releases/download/<tag>/<name>``) are fetched through the
GitHub REST API: github.com's robots.txt disallows ``/*/*/download/*`` for generic agents and points automated
clients to the API, which publishes no robots.txt. The URL in a manifest stays the human-readable release link.
The unauthenticated API allows 60 requests an hour per IP address; when ``GITHUB_TOKEN`` is set it is sent to
``api.github.com`` only, as an unredirected header (never forwarded to the asset host a download redirects to).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable
from urllib.parse import quote, urlsplit

from triadbom.robots import Robots

USER_AGENT = "TriadBOM/0.1 (research)"
PRODUCT = USER_AGENT.split("/", 1)[0]
DEFAULT_INTERVAL_S = 1.0
GITHUB_RELEASE = re.compile(r"^https://github\.com/([^/]+)/([^/]+)/releases/download/([^/]+)/([^/?#]+)$")
GITHUB_API = "https://api.github.com"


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
        self._robots: dict[str, Robots] = {}
        self._releases: dict[tuple[str, str, str], dict] = {}

    def _wait(self, host: str) -> None:
        last = self._last.get(host)
        if last is not None:
            gap = self._clock() - last
            if gap < self.interval_s:
                self._sleep(self.interval_s - gap)
        self._last[host] = self._clock()

    def _request(self, url: str, accept: str | None = None):
        host = urlsplit(url).netloc
        self._wait(host)
        headers = {"User-Agent": USER_AGENT}
        if accept:
            headers["Accept"] = accept
        req = urllib.request.Request(url, headers=headers)
        token = os.environ.get("GITHUB_TOKEN", "")
        if token and f"https://{host}" == GITHUB_API:
            req.add_unredirected_header("Authorization", f"Bearer {token}")
        return self._open(req, timeout=self.timeout_s)

    def allowed(self, url: str) -> bool:
        parts = urlsplit(url)
        host = parts.netloc
        if host not in self._robots:
            try:
                with self._request(f"{parts.scheme}://{host}/robots.txt") as resp:
                    robots = Robots.parse(resp.read().decode("utf-8", "replace"), PRODUCT)
            except urllib.error.HTTPError as exc:
                # RFC 9309: 4xx = no policy published (allow); 5xx = unreachable (disallow).
                if exc.code in (401, 403) or exc.code >= 500:
                    robots = Robots(disallow_all=True)
                else:
                    robots = Robots(allow_all=True)
            self._robots[host] = robots
        return self._robots[host].can_fetch(url)

    def get_bytes(self, url: str) -> bytes:
        target, accept = self.resolve(url)
        if not self.allowed(target):
            raise FetchError(f"robots.txt disallows {target}")
        with self._request(target, accept) as resp:
            return resp.read()

    def resolve(self, url: str) -> tuple[str, str | None]:
        """The URL to fetch for ``url`` and the Accept header it needs (GitHub release assets go through the API)."""
        m = GITHUB_RELEASE.match(url)
        if not m:
            return url, None
        owner, repo, tag, name = m.groups()
        key = (owner, repo, tag)
        if key not in self._releases:
            api = f"{GITHUB_API}/repos/{owner}/{repo}/releases/tags/{quote(tag, safe='')}"
            try:
                self._releases[key] = json.loads(self.get_bytes(api))
            except urllib.error.HTTPError as exc:
                raise FetchError(f"GitHub API {api} answered {exc.code}"
                                 + (" (unauthenticated rate limit; retry within the hour)" if exc.code == 403 else "")
                                 ) from exc
        assets = {a.get("name"): a.get("url") for a in self._releases[key].get("assets", [])}
        if not assets.get(name):
            raise FetchError(f"release {owner}/{repo}@{tag} has no asset {name}")
        return assets[name], "application/octet-stream"

    def download(self, url: str, dest: Path, sha256: str) -> Path:
        """Stream ``url`` to ``dest`` and verify its SHA-256; a mismatch deletes the file."""
        target, accept = self.resolve(url)
        if not self.allowed(target):
            raise FetchError(f"robots.txt disallows {target}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        part = dest.with_name(dest.name + ".part")
        digest = hashlib.sha256()
        with self._request(target, accept) as resp, open(part, "wb") as out:
            while block := resp.read(1 << 20):
                digest.update(block)
                out.write(block)
        if digest.hexdigest() != sha256.lower():
            part.unlink(missing_ok=True)
            raise FetchError(f"sha256 mismatch for {url}")
        part.replace(dest)
        return dest
