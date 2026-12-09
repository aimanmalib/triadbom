#!/usr/bin/env python3
"""Plan or fetch the OpenWrt corpus.

  python corpus/fetch_openwrt.py --dry-run            print every selected image with its SHA-256
  python corpus/fetch_openwrt.py --write-lock         also write corpus/openwrt.lock.json
  python corpus/fetch_openwrt.py --limit 1            download, verify, unpack, delete (one at a time)

Downloads go to the cache directory (TRIADBOM_CACHE, default ~/.cache/triadbom) and are deleted
after unpacking; firmware images never enter the repository.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from triadbom import corpus_openwrt as co  # noqa: E402
from triadbom.fetch import PoliteClient, cache_dir  # noqa: E402

LOCK_FILE = ROOT / "corpus" / "openwrt.lock.json"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true", help="print the plan; download no images")
    ap.add_argument("--write-lock", action="store_true", help="write corpus/openwrt.lock.json")
    ap.add_argument("--subtarget", action="append", help="restrict to these sub-targets")
    ap.add_argument("--comparison", action="store_true", help="process the comparison release targets")
    ap.add_argument("--limit", type=int, default=0, help="process at most N images (0 = all)")
    ap.add_argument("--keep-rootfs", action="store_true", help="keep the unpacked root filesystem")
    args = ap.parse_args(argv)

    cfg = co.load_config()
    client = PoliteClient()
    plan = co.build_plan(cfg, co.cached_profiles(client, cfg, cache_dir() / "meta"))
    targets = plan["comparison"] if args.comparison else plan["targets"]
    if args.subtarget:
        targets = [t for t in targets if t["subtarget"] in args.subtarget]

    if args.write_lock:
        LOCK_FILE.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    if args.dry_run or args.write_lock:
        for t in targets:
            print(f"{t['release']}\t{t['subtarget']}\t{t['profile']}\t{t['sha256']}\t{t['image']}")
        print(f"# targets={len(targets)} subtargets={len({t['subtarget'] for t in targets})} "
              f"missing={plan['missing_subtargets']} comparison={len(plan['comparison'])}", file=sys.stderr)
        return 0

    work = co.default_work()
    summary_dir = work / "summaries"
    for t in targets[: args.limit or None]:
        out = co.process(t, client, cfg, work, keep_rootfs=args.keep_rootfs)
        dest = summary_dir / t["release"] / t["subtarget"].replace("/", "-") / f"{t['profile']}.json"
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
        u = out["unpack"]
        print(f"{t['subtarget']}\t{t['profile']}\t{u['format']}\tverifiable={u['verifiable']}\t{u.get('reason') or ''}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
