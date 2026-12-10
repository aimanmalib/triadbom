#!/usr/bin/env python3
"""Lock the publisher package indexes that rule S11 compares installed versions with (paper Sec. 3.4).

  python corpus/fetch_index.py --write-lock   fetch every feed index of each locked release and sub-target
                                              (polite client, robots.txt, 1 request/s) into the cache and write
                                              corpus/openwrt-index.lock.json (URL, SHA-256, package count)
  python corpus/fetch_index.py --check-signatures
                                              keep the pinned indexes; fetch the signed packages.adb next to each
                                              apk index, verify it with the release's trusted key
                                              (corpus/openwrt.json package_index.trusted_keys) and record under
                                              "signed" whether index.json lists exactly the packages it signs
  python corpus/fetch_index.py --dry-run      print the feed URLs only

A feed that answers 404 (not every architecture has every feed) is recorded as absent. --write-lock runs the
signature check too. Rule S11 refuses an apk index whose lock entry is not "verified" with "matches": true.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import sys
import urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from triadbom import corpus_index as ci  # noqa: E402
from triadbom import corpus_openwrt as co  # noqa: E402
from triadbom.evidence import publisher  # noqa: E402
from triadbom.fetch import PoliteClient, cache_dir  # noqa: E402


def pairs(lock: dict) -> list[tuple[str, str]]:
    return sorted({(t["release"], t["subtarget"]) for t in lock["targets"]})


COMMENT = ("Written by corpus/fetch_index.py: publisher package indexes per release and sub-target (rule S11). "
           "A feed listed under 'absent' answered 404. 'signed' = the feed's signed packages.adb, its signature "
           "status and whether index.json lists exactly what it signs.")


def fetch_retry(client, url: str, tries: int = 3) -> bytes:
    for attempt in range(tries):
        try:
            return client.get_bytes(url)
        except (http.client.IncompleteRead, ConnectionError, TimeoutError):
            if attempt == tries - 1:
                raise
    raise AssertionError("unreachable")


def sign_check(cfg: dict, client, cache: Path, key: str, entry: dict, data: bytes) -> None:
    """Add the "signed" record to one lock entry (nothing for a release without a signed database). The signed
    file is cached next to the index so a re-run checks the same bytes."""
    release, subtarget = key.split("/", 1)
    name = ci.signed_file(cfg, release)
    if name is None:
        return
    url = ci.signed_url(entry["url"], name)
    path = ci.cache_path(cache, release, subtarget, entry["feed"], url)
    if path.exists():
        signed = path.read_bytes()
    else:
        signed = fetch_retry(client, url)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(signed)
    entry["signed"] = ci.check_signed(cfg, release, data, signed, url)


def check_lock(cfg: dict, client, cache: Path) -> int:
    """--check-signatures: the pinned index files are kept (re-downloaded against their pin when not cached)."""
    path = ROOT / cfg["package_index"]["lock"]
    doc = json.loads(path.read_text(encoding="utf-8"))
    doc["_comment"] = COMMENT
    bad = 0
    for key, entries in doc["indexes"].items():
        release, subtarget = key.split("/", 1)
        for entry in entries:
            cached = ci.cache_path(cache, release, subtarget, entry["feed"], entry["url"])
            if not cached.exists() or hashlib.sha256(cached.read_bytes()).hexdigest() != entry["sha256"]:
                cached.parent.mkdir(parents=True, exist_ok=True)
                client.download(entry["url"], cached, entry["sha256"])
            sign_check(cfg, client, cache, key, entry, cached.read_bytes())
            bad += not ci.trusted(entry)
        print(f"{key}: " + ", ".join(f"{e['feed']} {e.get('signed', {}).get('status')}"
                                      f"{'' if e.get('signed', {}).get('matches') else ' (differs)'}"
                                      for e in entries), file=sys.stderr)
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return 1 if bad else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--write-lock", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--check-signatures", action="store_true")
    args = ap.parse_args(argv)
    cfg = co.load_config()
    if args.check_signatures:
        return check_lock(cfg, PoliteClient(), cache_dir())
    lock = json.loads((ROOT / "corpus" / "openwrt.lock.json").read_text(encoding="utf-8"))
    client, cache = PoliteClient(), cache_dir()
    profiles = co.cached_profiles(client, cfg, cache / "meta")
    out: dict[str, list[dict]] = {}
    absent: dict[str, list[str]] = {}
    for release, subtarget in pairs(lock):
        prof = profiles(release, subtarget)
        if prof is None:
            print(f"{release} {subtarget}: no profiles.json", file=sys.stderr)
            continue
        key = ci.lock_key(release, subtarget)
        for feed, url in ci.feed_urls(cfg, release, subtarget, prof):
            if args.dry_run:
                print(url)
                continue
            try:
                data = client.get_bytes(url)
            except urllib.error.HTTPError as exc:
                if exc.code != 404:
                    raise
                absent.setdefault(key, []).append(feed)
                continue
            path = ci.cache_path(cache, release, subtarget, feed, url)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            entry = {"feed": feed, "url": url, "sha256": hashlib.sha256(data).hexdigest(),
                     "packages": len(publisher.parse(data))}
            sign_check(cfg, client, cache, key, entry, data)
            out.setdefault(key, []).append(entry)
        if not args.dry_run:
            print(f"{key}: {len(out.get(key, []))} feeds, absent {absent.get(key, [])}", file=sys.stderr)
    if args.write_lock:
        doc = {"_comment": COMMENT,
               "indexes": out, "absent": absent}
        (ROOT / cfg["package_index"]["lock"]).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
