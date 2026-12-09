#!/usr/bin/env python3
"""RQ4, cost: seconds per image (median, p95), corpus total, peak memory per image and the re-run cost after one
declared-component change, counted from the evidence records that experiments/rq1_audit.py wrote.

  python experiments/rq4_cost.py      -> results/rq4_cost.json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from triadbom import corpus_scan as cs, rq4  # noqa: E402


def main() -> int:
    records = [r for r in cs.load_records(ROOT / "evidence" / "openwrt") if r.get("schema") == cs.SCHEMA]
    havpe = json.loads((ROOT / "results" / "havpe_evidence.json").read_text(encoding="utf-8"))
    result = rq4.build(records, havpe)
    out = ROOT / "results" / "rq4_cost.json"
    out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    s = result["seconds_per_image"]["total"]
    print(f"images={result['images']} median={s.get('median')}s p95={s.get('p95')}s -> {out.name}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
