#!/usr/bin/env python3
"""RQ1, SBOM layer: scan the locked OpenWrt corpus and aggregate the evidence records.

  python experiments/rq1_sbom.py                     scan every primary image not yet recorded, then aggregate
  python experiments/rq1_sbom.py --comparison        also scan the 24.10.4 comparison images
  python experiments/rq1_sbom.py --limit 5           scan at most five new images
  python experiments/rq1_sbom.py --aggregate-only    rebuild the result from evidence/ without downloading

Images are fetched one at a time into the cache directory, verified against the published SHA-256 and
deleted after the scan. One compact record per image is written to evidence/openwrt/<release>/<sub-target>/.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from triadbom import corpus_openwrt as co  # noqa: E402
from triadbom import corpus_scan as cs  # noqa: E402
from triadbom.fetch import PoliteClient, cache_dir  # noqa: E402

LOCK_FILE = ROOT / "corpus" / "openwrt.lock.json"
EVIDENCE = ROOT / "evidence"
RESULT = ROOT / "results" / "rq1_sbom_partial.json"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--comparison", action="store_true", help="also scan the comparison release images")
    ap.add_argument("--subtarget", action="append", help="restrict to these sub-targets")
    ap.add_argument("--limit", type=int, default=0, help="scan at most N new images (0 = all)")
    ap.add_argument("--aggregate-only", action="store_true", help="only rebuild the result file")
    ap.add_argument("--output", type=Path, default=RESULT, help="result file")
    args = ap.parse_args(argv)

    plan = json.loads(LOCK_FILE.read_text(encoding="utf-8"))
    targets = plan["targets"] + (plan["comparison"] if args.comparison else [])
    if args.subtarget:
        targets = [t for t in targets if t["subtarget"] in args.subtarget]

    if not args.aggregate_only:
        cfg, client = co.load_config(), PoliteClient()
        work, meta = co.default_work(), cache_dir() / "meta"
        todo = [t for t in targets if not cs.is_current(cs.evidence_path(EVIDENCE, t), t)]
        for t in todo[: args.limit or None]:
            try:
                rec = cs.scan_target(t, client, cfg, work, meta)
            except Exception as exc:  # one failed image must not stop the corpus; it is reported
                print(f"FAIL\t{t['release']}\t{t['subtarget']}\t{t['profile']}\t{type(exc).__name__}: {exc}",
                      file=sys.stderr)
                continue
            cs.write_record(cs.evidence_path(EVIDENCE, t), rec)
            m = cs.image_metrics(rec)
            print(f"{t['release']}\t{t['subtarget']}\t{t['profile']}\tverifiable={rec['image']['verifiable']}\t"
                  f"S1={m['s1_undeclared']} (acc {m['s1_undeclared_accuracy']})\t{rec['timing_s']['total']}s",
                  flush=True)

    records = cs.load_records(EVIDENCE / "openwrt")
    wanted = {(t["release"], t["subtarget"], t["profile"]) for t in targets}
    records = [r for r in records if (r["target"]["release"], r["target"]["subtarget"], r["target"]["profile"]) in wanted]
    result = cs.aggregate(records)
    result["generated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    result["corpus"] = {"lock": "corpus/openwrt.lock.json", "planned": len(targets),
                        "missing": sorted(f"{t['release']} {t['subtarget']} {t['profile']}" for t in targets
                                          if (t["release"], t["subtarget"], t["profile"]) not in
                                          {(r["target"]["release"], r["target"]["subtarget"], r["target"]["profile"])
                                           for r in records})}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"images={result['images']} subtargets={result['subtargets']} -> {args.output.name}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
