#!/usr/bin/env python3
"""Lock, fetch and scan the IoT domain corpus (paper Sec. 5, RQ5).

  python corpus/fetch_domains.py --write-lock   query the releases, download each artefact once, write corpus/domains.lock.json
  python corpus/fetch_domains.py --dry-run      print the locked members
  python corpus/fetch_domains.py --from-evidence  rebuild results/rq5_domains.json from evidence/domains (offline)
  python corpus/fetch_domains.py                download (verified), scan, write evidence/domains/<id>.json and
                                                results/rq5_domains.json; downloads are deleted afterwards
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from triadbom import corpus_domains as cd  # noqa: E402
from triadbom.fetch import PoliteClient  # noqa: E402

EVIDENCE_DIR = ROOT / "evidence" / "domains"
RESULT_FILE = ROOT / "results" / "rq5_domains.json"


def _dump(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, default=str) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--write-lock", action="store_true", help="query the releases and write the lock file")
    ap.add_argument("--dry-run", action="store_true", help="print the locked members; download nothing")
    ap.add_argument("--from-evidence", action="store_true", help="rebuild the result from stored reports; no network")
    ap.add_argument("--keep", action="store_true", help="keep downloaded artefacts")
    args = ap.parse_args(argv)

    cfg, client, work = cd.load_config(), PoliteClient(), cd.default_work()
    if args.from_evidence:
        lock = cd.read_lock()
        rows = [cd.row(e, lock[e["id"]], json.loads((EVIDENCE_DIR / f"{e['id']}.json").read_text(encoding="utf-8")))
                for e in cfg["images"]]
        _dump(RESULT_FILE, cd.summarise(rows))
        return 0
    if args.write_lock:
        _dump(cd.LOCK_FILE, cd.build_lock(client, cfg, work))
    lock = cd.read_lock()
    if args.dry_run or args.write_lock:
        for e in cfg["images"]:
            m = lock[e["id"]]["member"]
            print(f"{e['id']}\t{e['device_class']}\t{m['name']}\t{m['sha256']}")
        return 0
    rows = []
    try:
        for e in cfg["images"]:
            report, row = cd.scan_entry(e, lock[e["id"]], client, work, keep=args.keep)
            _dump(EVIDENCE_DIR / f"{e['id']}.json", report)
            print(f"{e['id']}: {row['label']} {row['format']} {report['summary']['by_verdict']}", file=sys.stderr)
            rows.append(row)
    finally:
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)
    _dump(RESULT_FILE, cd.summarise(rows))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
