#!/usr/bin/env python3
"""Lock, fetch and scan the Home Assistant Voice PE corpus (three releases, paper Sec. 5).

  python corpus/fetch_havpe.py --write-lock     resolve assets, models and commits; write corpus/havpe.lock.json
  python corpus/fetch_havpe.py --dry-run        print the locked artefacts
  python corpus/fetch_havpe.py                  download (verified), scan, write evidence/havpe/<release>.json
                                                and results/havpe_evidence.json; images are deleted afterwards
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from triadbom import corpus_havpe as ch  # noqa: E402
from triadbom.fetch import PoliteClient  # noqa: E402

EVIDENCE_DIR = ROOT / "evidence" / "havpe"
RESULT_FILE = ROOT / "results" / "havpe_evidence.json"


def _dump(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, default=str) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--write-lock", action="store_true", help="query the GitHub API and write the lock file")
    ap.add_argument("--dry-run", action="store_true", help="print the locked artefacts; download nothing")
    ap.add_argument("--release", action="append", help="restrict to these releases")
    ap.add_argument("--keep", action="store_true", help="keep downloaded images and ELF files")
    args = ap.parse_args(argv)

    cfg, client = ch.load_config(), PoliteClient()
    if args.write_lock:
        _dump(ch.LOCK_FILE, ch.build_lock(client, cfg))
    lock = json.loads(ch.LOCK_FILE.read_text(encoding="utf-8"))
    entries = [e for e in lock["releases"] if not args.release or e["tag"] in args.release]
    if args.dry_run or args.write_lock:
        for e in entries:
            for rel, item in ch._files(e):
                print(f"{e['tag']}\t{rel}\t{item['sha256']}\t{item['url']}")
        return 0
    reports = []
    for e in entries:
        report = ch.scan_release(e, client, ch.default_work(), keep=args.keep)
        _dump(EVIDENCE_DIR / f"{e['tag']}.json", report)
        print(f"{e['tag']}: {report['summary']}", file=sys.stderr)
        reports.append(report)
    if not args.release:
        _dump(RESULT_FILE, ch.summarise(reports))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
