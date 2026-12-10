"""Run the labelled mutation benchmark (paper Sec. 5, RQ2) and write ``results/rq2_bench.json`` + ``results/rq2_cases.json``.

    uv run python bench/run_bench.py            # all bases; per-base records are cached, so a rerun resumes
    uv run python bench/run_bench.py --only havpe --dry-run

Bases are downloaded once (SHA-256 verified, polite client) into the cache directory and deleted after use.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from triadbom import config  # noqa: E402
from triadbom.bench import collude, runner  # noqa: E402
from triadbom.fetch import PoliteClient, cache_dir  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", default="", help="run only the bases whose id contains this text")
    ap.add_argument("--dry-run", action="store_true", help="run, but do not write results/")
    args = ap.parse_args(argv)
    bench = config.load("bench")
    records = runner.run(bench, PoliteClient(), cache_dir(), only=args.only)
    out = runner.result(records, bench)
    print(json.dumps({k: out[k] for k in ("cases", "operators", "bases", "detected", "macro")}), file=sys.stderr)
    coll_path = REPO / "results" / "rq2_collusion.json"
    if coll_path.exists():  # bench/run_collusion.py result: keep its summary attached
        out = collude.attach(out, json.loads(coll_path.read_text(encoding="utf-8")), bench, config.load("collusion"))
    if not args.dry_run and not args.only:
        (REPO / "results" / "rq2_bench.json").write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
        rows = runner.case_rows(records)
        (REPO / "results" / "rq2_cases.json").write_text(
            "[\n" + ",\n".join(json.dumps(r, separators=(",", ":")) for r in rows) + "\n]\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
