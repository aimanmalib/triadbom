#!/usr/bin/env python3
"""RQ1 follow-up: post-quantum readiness of the locked OpenWrt corpus, re-evaluated from stored evidence only.

  python experiments/rq1_pqc.py                            aggregate from evidence/pqc/openwrt-references.json
  python experiments/rq1_pqc.py --reference ROOTFS [...]   re-read reference root filesystems first, then aggregate

Nothing is downloaded. The per-image records under evidence/openwrt keep counts and package versions; the static
crypto rows keep the SHA-256 of each image's SSH server binary. A reference is a root filesystem unpacked earlier
by the scanner (one per release); its names are stored in evidence/pqc so the aggregation reruns from the
repository. See triadbom/pqc.py for the link bases.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from triadbom import config, pqc  # noqa: E402
from triadbom import corpus_scan as cs  # noqa: E402

EVIDENCE = ROOT / "evidence" / "openwrt"
REFERENCES = ROOT / "evidence" / "pqc" / "openwrt-references.json"
STATIC = ROOT / "results" / "rq1_static_crypto.json"
OUT = ROOT / "results" / "rq1_pqc.json"
SCHEMA = "triadbom.rq1-pqc/1"


def records(evidence: Path) -> list[tuple[list[str], dict]]:
    """(key, record) for every stored image record: key = [release, target/subtarget, profile]."""
    out = []
    for path in sorted(evidence.rglob("*.json")):
        rec = json.loads(path.read_text(encoding="utf-8"))
        if rec.get("schema") != cs.SCHEMA:
            continue
        rel = path.relative_to(evidence).parts
        out.append(([rel[0], rel[1].replace("-", "/", 1), path.stem], rec))
    return out


def read_references(roots: list[Path], recs: list[tuple[list[str], dict]], catalogue: dict) -> list[dict]:
    by_db = {rec["evidence"]["package_db"].get("sha256"): key for key, rec in recs}
    refs = []
    for root in roots:
        ref = pqc.reference(root, catalogue)
        ref["corpus_image"] = by_db.get(ref["package_db_sha256"])
        refs.append(ref)
    return sorted(refs, key=lambda r: r["release"])


def build(recs: list[tuple[list[str], dict]], static: dict, refs: list[dict], catalogue: dict) -> dict:
    rows_by_sha = {r["image_sha256"]: r for r in static.get("rows", [])}
    rows = [pqc.assess(key, rec, rows_by_sha.get(rec["image"]["sha256"]), refs, catalogue) for key, rec in recs]
    cfg = catalogue["pqc"]
    return {"schema": SCHEMA, "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "classes": cfg["classes"], "hybrid_ssh_kex_names": cfg["hybrid_ssh_kex"],
            "references": [{k: v for k, v in r.items() if k != "package_db_sha256"} for r in refs],
            **pqc.aggregate(rows, refs, cfg), "rows": rows}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--reference", type=Path, action="append", default=[],
                    help="unpacked root filesystem of one corpus release (repeatable); refreshes the stored names")
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args(argv)
    catalogue = config.load("algorithms")
    recs = records(EVIDENCE)
    if args.reference:
        refs = read_references(args.reference, recs, catalogue)
        REFERENCES.parent.mkdir(parents=True, exist_ok=True)
        REFERENCES.write_text(json.dumps(refs, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    refs = json.loads(REFERENCES.read_text(encoding="utf-8"))
    result = build(recs, json.loads(STATIC.read_text(encoding="utf-8")), refs, catalogue)
    args.out.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    summary = {k: result[k] for k in ("images", "ssh_basis", "ssh_hybrid_kex_images", "ssh_unverifiable_images",
                                      "ca_basis", "ca_post_quantum_images")}
    print(json.dumps(summary), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
