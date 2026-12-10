#!/usr/bin/env python3
"""Lock the publisher package indexes that rule S11 compares installed versions with (paper Sec. 3.4).

  python corpus/fetch_index.py --write-lock   fetch every feed index of each locked release and sub-target
                                              (polite client, robots.txt, 1 request/s) into the cache and write
                                              corpus/openwrt-index.lock.json (URL, SHA-256, package count)
  python corpus/fetch_index.py --dry-run      print the feed URLs only

A feed that answers 404 (not every architecture has every feed) is recorded as absent.
"""

from __future__ import annotations

import argparse
import hashlib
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


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--write-lock", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    cfg = co.load_config()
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
            out.setdefault(key, []).append({"feed": feed, "url": url, "sha256": hashlib.sha256(data).hexdigest(),
                                            "packages": len(publisher.parse(data))})
        if not args.dry_run:
            print(f"{key}: {len(out.get(key, []))} feeds, absent {absent.get(key, [])}", file=sys.stderr)
    if args.write_lock:
        doc = {"_comment": "Written by corpus/fetch_index.py: publisher package indexes per release and sub-target "
                           "(rule S11). A feed listed under 'absent' answered 404.",
               "indexes": out, "absent": absent}
        (ROOT / cfg["package_index"]["lock"]).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
