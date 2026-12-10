"""Publisher package indexes of the OpenWrt corpus (rule S11): which feed files belong to a release and target,
the SHA-256 lock that pins them, and loading them (verified) as one ``PublisherIndex``.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from triadbom.evidence import publisher
from triadbom.fetch import FetchError

REPO = Path(__file__).resolve().parent.parent


def index_file(cfg: dict, release: str) -> str:
    for prefix, name in cfg["package_index"]["file_by_release"].items():
        if release.startswith(prefix):
            return name
    raise KeyError(release)


def feed_urls(cfg: dict, release: str, subtarget: str, profiles: dict) -> list[tuple[str, str]]:
    """(feed, url) for the target feed, the kernel-module feed and each architecture feed of ``profiles``."""
    name = index_file(cfg, release)
    base = f"{cfg['base_url']}/{release}"
    target = f"{base}/targets/{subtarget}"
    kernel = profiles["linux_kernel"]
    kmods = f"{kernel['version']}-{kernel['release']}-{kernel['vermagic']}"
    out = [("target", f"{target}/packages/{name}"), ("kmods", f"{target}/kmods/{kmods}/{name}")]
    arch = profiles["arch_packages"]
    out += [(feed, f"{base}/packages/{arch}/{feed}/{name}") for feed in cfg["package_index"]["arch_feeds"]]
    return out


def lock_key(release: str, subtarget: str) -> str:
    return f"{release}/{subtarget}"


def load_lock(cfg: dict) -> dict:
    path = REPO / cfg["package_index"]["lock"]
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"indexes": {}}


def cache_path(cache: Path, release: str, subtarget: str, feed: str, url: str) -> Path:
    return cache / "index" / release / subtarget.replace("/", "-") / f"{feed}-{url.rsplit('/', 1)[-1]}"


def load(cfg: dict, release: str, subtarget: str, cache: Path, client=None) -> publisher.PublisherIndex | None:
    """The pinned index of one release and target (downloaded with ``client`` when not cached); None = not locked."""
    entries = load_lock(cfg)["indexes"].get(lock_key(release, subtarget))
    if not entries:
        return None
    paths = []
    for entry in entries:
        path = cache_path(cache, release, subtarget, entry["feed"], entry["url"])
        if not path.exists() or hashlib.sha256(path.read_bytes()).hexdigest() != entry["sha256"]:
            if client is None:
                raise FetchError(f"index not cached: {entry['url']}")
            client.download(entry["url"], path, entry["sha256"])
        paths.append(path)
    return publisher.load(paths)
