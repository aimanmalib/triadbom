"""Run the baselines on the mutation benchmark (paper Sec. 5, RQ3) and write ``results/rq3_baselines.json``.

    uv run python bench/run_baselines.py               # all bases; per-base records are cached, so a rerun resumes
    uv run python bench/run_baselines.py --only havpe --dry-run

Same bases, seeds and cases as bench/run_bench.py (data/bench.json); baselines and tool versions come from
data/baselines.json; tools are the official releases installed in $TRIADBOM_TOOLS (default <cache>/tools).
The TriadBOM row is copied from results/rq2_bench.json, so the two tables come from the same case set.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from triadbom import config  # noqa: E402
from triadbom.bench import baseline_run, baselines  # noqa: E402
from triadbom.fetch import DEFAULT_INTERVAL_S, PoliteClient, cache_dir  # noqa: E402


def versions(cfg: dict) -> dict[str, str]:
    out = {}
    for name in cfg["tools"]:
        path = baselines.tool(cfg, name)
        if path is None:
            continue
        arg = {"cbomkit-theia": ["--help"], "ntia-conformance-checker": ["-V"]}.get(name, ["--version"])
        if name in ("syft", "sbomqs"):
            arg = ["version"]
        proc = subprocess.run([str(path), *arg], capture_output=True, text=True, timeout=60)
        text = (proc.stdout + proc.stderr)
        lines = [ln for ln in text.splitlines() if any(ch.isdigit() for ch in ln)]
        line = next((ln for ln in lines if "ersion" in ln), lines[0] if len(lines) == 1 else "")
        out[name] = line.strip()[:80] or cfg["tools"][name]["version"]
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", default="", help="run only the bases whose id contains this text")
    ap.add_argument("--dry-run", action="store_true", help="run, but do not write results/")
    ap.add_argument("--shard", default="0/1", help="I/N: run every N-th base starting at I (parallel processes "
                    "share the per-base cache; a last run without --shard writes the result)")
    args = ap.parse_args(argv)
    bench, cfg = config.load("bench"), config.load("baselines")
    names = baselines.available(cfg)
    missing = [n for n in cfg["baselines"] if n not in names]
    print(f"baselines: {', '.join(names)}; not installed: {', '.join(missing) or 'none'}", file=sys.stderr)
    shard = tuple(int(x) for x in args.shard.split("/"))
    client = PoliteClient(interval_s=DEFAULT_INTERVAL_S * shard[1])  # N parallel shards stay at one request per interval
    records = baseline_run.run(names, bench, cfg, client, cache_dir(),
                               log=lambda line: print(line, file=sys.stderr), only=args.only,
                               shard=shard)
    out = baseline_run.aggregate(records, names, bench, cfg)
    out["tools"] = versions(cfg)
    out["not_installed"] = missing
    rq2 = REPO / "results" / "rq2_bench.json"
    if rq2.exists():
        ours = json.loads(rq2.read_text(encoding="utf-8"))
        out["triadbom"] = {"cases": ours["cases"], "detected": ours["detected"], "macro": ours["macro"],
                           "per_class": {k: {"recall": v["recall"], "precision": v["precision"]}
                                         for k, v in ours["per_class"].items()}}
    print(json.dumps({n: [b["detected"], b["macro_recall"]] for n, b in out["baselines"].items()}), file=sys.stderr)
    if not args.dry_run and not args.only and args.shard == "0/1":
        (REPO / "results" / "rq3_baselines.json").write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
