#!/usr/bin/env python3
"""Rule S5 over the official OpenWrt target SBOMs: declared CPEs looked up in the NVD CVE API 2.0.

  python experiments/s5_openwrt.py              look up every distinct CPE (cached, 6.5 s between requests)
  python experiments/s5_openwrt.py --offline    use only answers already in the cache

Findings are NEEDS-REVIEW by design (OpenWrt backports fixes without changing the upstream version).
The result records how many declared components carry a CPE at all, how many CPEs match CVEs, and the
lookup date, because NVD answers change over time.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from triadbom import __version__, config  # noqa: E402
from triadbom import corpus_scan as cs  # noqa: E402
from triadbom.declared import claims  # noqa: E402
from triadbom.fetch import PoliteClient, cache_dir  # noqa: E402
from triadbom.rules import vulnerable  # noqa: E402
from triadbom.vuln import NvdLookup, cpe23  # noqa: E402

LOCK_FILE = ROOT / "corpus" / "openwrt.lock.json"
RESULT = ROOT / "results" / "s5_openwrt.json"


def documents(plan: dict) -> list[tuple[str, str, str]]:
    seen, out = set(), []
    for t in plan["targets"] + plan.get("comparison", []):
        if (t["release"], t["subtarget"]) not in seen:
            seen.add((t["release"], t["subtarget"]))
            out.append((t["release"], t["subtarget"], t["bom_url"]))
    return out


def evaluate(paths: list[tuple[str, str, Path]], lookup: NvdLookup) -> dict:
    cfg = config.load("rules")
    rows, cpes, verdicts = [], set(), Counter()
    for release, sub, path in paths:
        doc = claims.load(path)
        with_cpe = [c for c in doc.components if c.cpe and cpe23(c.cpe)]
        cpes.update(cpe23(c.cpe) for c in with_cpe)
        findings = vulnerable.check([doc], lookup, cfg)
        verdicts.update(f.verdict for f in findings)
        rows.append({"release": release, "subtarget": sub, "file": doc.source_file, "sha256": doc.sha256,
                     "components": len(doc.components), "components_with_cpe": len(with_cpe),
                     "findings": [{"verdict": f.verdict, **{k: f.params[k] for k in ("cpe", "cves", "components", "fetched_at")
                                                            if k in f.params}} for f in findings]})
    matched = {f["cpe"] for r in rows for f in r["findings"] if f["verdict"] == "NEEDS-REVIEW"}
    dates = sorted({f.get("fetched_at", "") for r in rows for f in r["findings"]} - {""})
    return {"schema": "triadbom.s5_openwrt/1", "tool": {"name": "triadbom", "version": __version__},
            "source": cfg["nvd"]["source_url"], "documents": len(rows),
            "components": sum(r["components"] for r in rows),
            "components_with_cpe": sum(r["components_with_cpe"] for r in rows),
            "distinct_cpes": len(cpes), "distinct_cpes_with_cves": len(matched),
            "findings_by_verdict": dict(sorted(verdicts.items())), "per_document": rows,
            "lookup_dates": [d[:10] for d in dates[:1] + dates[-1:]]}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--offline", action="store_true", help="use cached NVD answers only")
    ap.add_argument("--output", type=Path, default=RESULT, help="result file")
    args = ap.parse_args(argv)
    plan = json.loads(LOCK_FILE.read_text(encoding="utf-8"))
    client, meta = PoliteClient(), cache_dir() / "meta"
    paths = []
    for release, sub, url in documents(plan):
        path = cs.cached_document(client, url, meta / release / f"{sub.replace('/', '-')}.bom.cdx.json")
        if path is not None:
            paths.append((release, sub, path))
    lookup = NvdLookup(config.load("rules")["nvd"], cache_dir() / "nvd", None if args.offline else client)
    result = evaluate(paths, lookup)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"documents {result['documents']}\tcomponents with CPE {result['components_with_cpe']}/{result['components']}"
          f"\tCPEs with CVEs {result['distinct_cpes_with_cves']}/{result['distinct_cpes']}\t{result['findings_by_verdict']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
