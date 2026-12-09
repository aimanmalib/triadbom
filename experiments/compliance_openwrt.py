#!/usr/bin/env python3
"""Compliance (rules P1-P3) of the official OpenWrt target SBOMs in the locked corpus.

  python experiments/compliance_openwrt.py              check every target SBOM of the corpus (and comparison set)

Each target-wide ``.bom.cdx.json`` is read from the cache directory (downloaded once, politely, when
absent) and checked against the NTIA 2021, CISA 2025 and BSI TR-03183-2 element lists in
data/policy.json. Compliance is a property of the document, so it is measured once per SBOM, not per image.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from triadbom import __version__, config  # noqa: E402
from triadbom import corpus_scan as cs  # noqa: E402
from triadbom.declared import claims  # noqa: E402
from triadbom.fetch import PoliteClient, cache_dir  # noqa: E402
from triadbom.rules import compliance  # noqa: E402

LOCK_FILE = ROOT / "corpus" / "openwrt.lock.json"
RESULT = ROOT / "results" / "compliance_openwrt.json"


def documents(plan: dict) -> list[tuple[str, str, str]]:
    """(release, sub-target, bom_url) once per target SBOM, in plan order."""
    seen, out = set(), []
    for t in plan["targets"] + plan.get("comparison", []):
        key = (t["release"], t["subtarget"])
        if key not in seen:
            seen.add(key)
            out.append((t["release"], t["subtarget"], t["bom_url"]))
    return out


def evaluate(paths: list[tuple[str, str, Path]]) -> dict:
    policy, cfg = config.load("policy")["minimum_elements"], config.load("rules")
    rows = []
    for release, sub, path in paths:
        doc = claims.load(path)
        findings, summary = compliance.check([doc], policy, cfg)
        rows.append({"release": release, "subtarget": sub, "file": doc.source_file, "sha256": doc.sha256,
                     "spec_version": doc.details.get("spec_version", ""), "components": summary[0]["components"],
                     "findings": len(findings), "standards": summary[0]["standards"]})
    standards = {}
    for std in policy["standards"]:
        per_doc = [r["standards"][std["id"]] for r in rows]
        standards[std["id"]] = {
            "rule": std["rule"], "status": std["status"], "source_url": std["source_url"],
            "documents_fully_compliant": sum(1 for s in per_doc if s["elements_met"] == s["elements_checked"]),
            "elements_checked": max((s["elements_checked"] for s in per_doc), default=0),
            "elements_met_min": min((s["elements_met"] for s in per_doc), default=0),
            "elements_met_max": max((s["elements_met"] for s in per_doc), default=0),
            "elements_never_met": sorted({e for s in per_doc for e, v in s["coverage_pct"].items()
                                          if all(o["coverage_pct"].get(e, 0.0) == 0.0 for o in per_doc)}),
        }
    return {"schema": "triadbom.compliance_openwrt/1", "tool": {"name": "triadbom", "version": __version__},
            "documents": len(rows), "standards": standards, "per_document": rows}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--output", type=Path, default=RESULT, help="result file")
    args = ap.parse_args(argv)
    plan = json.loads(LOCK_FILE.read_text(encoding="utf-8"))
    client, meta = PoliteClient(), cache_dir() / "meta"
    paths = []
    for release, sub, url in documents(plan):
        path = cs.cached_document(client, url, meta / release / f"{sub.replace('/', '-')}.bom.cdx.json")
        if path is None:
            print(f"MISSING\t{release}\t{sub}", file=sys.stderr)
            continue
        paths.append((release, sub, path))
    result = evaluate(paths)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    for sid, s in result["standards"].items():
        print(f"{sid}\tcompliant {s['documents_fully_compliant']}/{result['documents']}\t"
              f"elements met {s['elements_met_min']}-{s['elements_met_max']}/{s['elements_checked']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
