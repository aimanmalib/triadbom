#!/usr/bin/env python3
"""RQ1, real-world audit: scan the locked OpenWrt corpus with every layer (SBOM, CBOM, AI) and aggregate.

  python experiments/rq1_audit.py                    scan every image (primary + comparison) without a current record
  python experiments/rq1_audit.py --limit 5          scan at most five new images
  python experiments/rq1_audit.py --no-validate      skip the second-tool re-check (Syft, openssl)
  python experiments/rq1_audit.py --aggregate-only   rebuild results/rq1.json from evidence/ without downloading

Each image runs in a fresh process (peak memory per image), one at a time: fetched into the cache directory,
verified against the published SHA-256, scanned and deleted. One compact record per image is written to
evidence/openwrt/<release>/<sub-target>/. The Voice PE releases come from results/havpe_evidence.json.
"""

from __future__ import annotations

import argparse
import json
import multiprocessing
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from triadbom import corpus_scan as cs, rq1  # noqa: E402

LOCK_FILE = ROOT / "corpus" / "openwrt.lock.json"
HAVPE = ROOT / "results" / "havpe_evidence.json"
EVIDENCE = ROOT / "evidence"
RESULT = ROOT / "results" / "rq1.json"
SAMPLE = 40  # paper Sec. 5: findings re-checked with a second tool and reported as manual validation


def key(t: dict) -> tuple[str, str, str]:
    return t["release"], t["subtarget"], t["profile"]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--limit", type=int, default=0, help="scan at most N new images (0 = all)")
    ap.add_argument("--no-validate", action="store_true", help="skip the second-tool re-check")
    ap.add_argument("--aggregate-only", action="store_true", help="only rebuild the result file")
    ap.add_argument("--output", type=Path, default=RESULT, help="result file")
    args = ap.parse_args(argv)

    plan = json.loads(LOCK_FILE.read_text(encoding="utf-8"))
    targets = plan["targets"] + plan["comparison"]

    if not args.aggregate_only:
        todo = [t for t in targets if not cs.is_current(cs.evidence_path(EVIDENCE, t), t)]
        ctx = multiprocessing.get_context("spawn")
        for t in todo[: args.limit or None]:
            # a fresh interpreter per image: ru_maxrss then belongs to this image alone
            with ProcessPoolExecutor(max_workers=1, mp_context=ctx) as pool:
                try:
                    rec = pool.submit(rq1.scan_one, t, str(EVIDENCE), not args.no_validate).result()
                except Exception as exc:  # one failed image must not stop the corpus; it is reported
                    print("FAIL", *key(t), f"{type(exc).__name__}: {exc}", sep="\t", file=sys.stderr, flush=True)
                    continue
            m = cs.image_metrics(rec)
            v = rec.get("validation", {})
            print(*key(t), sep="\t", end="\t")
            print(f"findings={rec['summary']['findings']}\tS1={m['s1_undeclared']}\t"
                  f"checked={len(v.get('rows', []))}{' ERR' if v.get('error') else ''}\t"
                  f"{rec['timing_s']['total']}s\t{rec['memory_mib']['scanner']}MiB", flush=True)

    records = cs.load_records(EVIDENCE / "openwrt")
    wanted = {key(t) for t in targets}
    records = [r for r in records if key(r["target"]) in wanted and r.get("schema") == cs.SCHEMA]
    havpe = json.loads(HAVPE.read_text(encoding="utf-8"))
    cmp_t = plan["comparison"][0]
    result = rq1.build(records, havpe, {"release": plan["targets"][0]["release"],
                                        "comparison": {"old": cmp_t["release"], "subtarget": cmp_t["subtarget"]}},
                       SAMPLE)
    have = {key(r["target"]) for r in records}
    result["corpus"] = {"lock": "corpus/openwrt.lock.json", "planned": len(targets), "scanned": len(records),
                        "missing": sorted(" ".join(k) for k in wanted - have)}
    result["generated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"images={result['openwrt']['images']} subtargets={result['openwrt']['subtargets']} "
          f"missing={len(result['corpus']['missing'])} -> {args.output.name}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
