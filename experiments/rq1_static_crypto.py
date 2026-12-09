#!/usr/bin/env python3
"""RQ1 follow-up: statically bundled crypto (LibTomCrypt / LibTomMath inside dropbear) across the locked corpus.

  python experiments/rq1_static_crypto.py                  scan every image without a cached row
  python experiments/rq1_static_crypto.py --limit 3        scan at most three new images
  python experiments/rq1_static_crypto.py --aggregate-only rebuild results/rq1_static_crypto.json from cached rows

The stored v1 evidence records keep counts, not file contents, so each image is fetched again (published
SHA-256 checked, one request per second at most), unpacked, read and deleted, one at a time. One row per image
is cached under the cache directory; the result file keeps every row.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from triadbom import corpus_openwrt as co, static_crypto as sc  # noqa: E402
from triadbom.corpus_scan import cached_document  # noqa: E402
from triadbom.declared import claims  # noqa: E402
from triadbom.fetch import PoliteClient, cache_dir  # noqa: E402

LOCK_FILE = ROOT / "corpus" / "openwrt.lock.json"
RQ1 = ROOT / "results" / "rq1.json"
RESULT = ROOT / "results" / "rq1_static_crypto.json"


def row_path(t: dict) -> Path:
    return cache_dir() / "static-crypto" / t["release"] / t["subtarget"].replace("/", "-") / f"{t['profile']}.json"


def scan(t: dict, client: PoliteClient) -> dict:
    sub = t["subtarget"].replace("/", "-")
    meta = cache_dir() / "meta" / t["release"]
    paths = [cached_document(client, t["bom_url"], meta / f"{sub}.bom.cdx.json"),
             cached_document(client, t["profiles_url"], meta / f"{sub}.profiles.json")]
    out: dict = {}

    def on_rootfs(target: dict, result) -> None:
        if not (result.verifiable and result.rootfs):
            out["row"] = {"key": [t["release"], t["subtarget"], t["profile"]], "unverifiable": result.reason}
            return
        docs = [claims.load(p, result.sha256, target["image"]) for p in paths if p is not None]
        out["row"] = sc.image_row(target, Path(result.rootfs), docs)

    co.process(t, client, co.load_config(), co.default_work(), on_rootfs=on_rootfs)
    return out["row"]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--limit", type=int, default=0, help="scan at most N new images (0 = all)")
    ap.add_argument("--aggregate-only", action="store_true", help="only rebuild the result file")
    args = ap.parse_args(argv)
    plan = json.loads(LOCK_FILE.read_text(encoding="utf-8"))
    targets = plan["targets"] + plan["comparison"]
    if not args.aggregate_only:
        client = PoliteClient()
        todo = [t for t in targets if not row_path(t).exists()]
        for t in todo[: args.limit or None]:
            start = time.monotonic()
            try:
                row = scan(t, client)
            except Exception as exc:  # one failed image must not stop the corpus; it stays missing and reported
                print("FAIL", t["release"], t["subtarget"], t["profile"], f"{type(exc).__name__}: {exc}",
                      sep="\t", file=sys.stderr, flush=True)
                continue
            row_path(t).parent.mkdir(parents=True, exist_ok=True)
            row_path(t).write_text(json.dumps(row, sort_keys=True), encoding="utf-8")
            print(*row["key"], sorted(row.get("libraries", {})), f"{time.monotonic() - start:.1f}s", sep="\t",
                  flush=True)
    rows = [json.loads(row_path(t).read_text(encoding="utf-8")) for t in targets if row_path(t).exists()]
    scanned = [r for r in rows if "unverifiable" not in r]
    v1 = json.loads(RQ1.read_text(encoding="utf-8"))["openwrt"]["by_bom_confirmed"].get("cross", 0)
    result = sc.aggregate(scanned, len(targets), v1)
    result["unverifiable"] = [r for r in rows if "unverifiable" in r]
    result["generated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    RESULT.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in result.items() if k not in ("rows", "unverifiable")}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
