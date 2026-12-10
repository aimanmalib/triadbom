"""Publisher package indexes of the OpenWrt corpus (rule S11): which feed files belong to a release and target,
the SHA-256 lock that pins them, the signed database that vouches for an apk feed's ``index.json``, and loading
them (verified) as one ``PublisherIndex``.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from triadbom import adb
from triadbom.evidence import publisher
from triadbom.fetch import FetchError

REPO = Path(__file__).resolve().parent.parent


def _by_release(table: dict, release: str):
    for prefix, value in table.items():
        if release.startswith(prefix):
            return value
    raise KeyError(release)


def index_file(cfg: dict, release: str) -> str:
    return _by_release(cfg["package_index"]["file_by_release"], release)


def signed_file(cfg: dict, release: str) -> str | None:
    """The signed database published next to the index (apk feeds); None = the release has none to check."""
    try:
        return _by_release(cfg["package_index"].get("signed_file_by_release", {}), release)
    except KeyError:
        return None


def signed_url(index_url: str, name: str) -> str:
    return f"{index_url.rsplit('/', 1)[0]}/{name}"


def trusted_keys(cfg: dict, release: str) -> list:
    return [adb.load_key((REPO / k["file"]).read_bytes())
            for k in _by_release(cfg["package_index"]["trusted_keys"], release)]


def check_signed(cfg: dict, release: str, index_data: bytes, signed_data: bytes, url: str) -> dict:
    """The lock record for one feed: the signed database's URL and SHA-256, its signature status and whether
    the plain index lists exactly the packages and versions it signs."""
    out = {"url": url, "sha256": hashlib.sha256(signed_data).hexdigest()}
    try:
        out.update(adb.check_index(publisher.parse(index_data), signed_data, trusted_keys(cfg, release)))
    except adb.AdbError as exc:
        out.update({"status": "unreadable", "error": str(exc), "matches": False})
    return out


def trusted(entry: dict) -> bool:
    signed = entry.get("signed") or {}
    return signed.get("status") == "verified" and signed.get("matches") is True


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
    """The pinned index of one release and target (downloaded with ``client`` when not cached); None = not locked.
    For a release with a signed database, every feed must have been checked against it (``trusted``)."""
    entries = load_lock(cfg)["indexes"].get(lock_key(release, subtarget))
    if not entries:
        return None
    paths = []
    for entry in entries:
        if signed_file(cfg, release) and not trusted(entry):
            raise FetchError(f"index not vouched for by a verified signed database: {entry['url']}")
        path = cache_path(cache, release, subtarget, entry["feed"], entry["url"])
        if not path.exists() or hashlib.sha256(path.read_bytes()).hexdigest() != entry["sha256"]:
            if client is None:
                raise FetchError(f"index not cached: {entry['url']}")
            client.download(entry["url"], path, entry["sha256"])
        paths.append(path)
    return publisher.load(paths)
