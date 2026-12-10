"""Run the colluding-database operators CD1/CD2 (data/collusion.json) on the OpenWrt bases of the benchmark and write
``results/rq2_collusion.json``; a summary is attached to ``results/rq2_bench.json`` (key ``collusion``).

    uv run python bench/run_collusion.py            # per-base records are cached, so a rerun resumes
    uv run python bench/run_collusion.py --only ath79 --dry-run

Each base is downloaded once (SHA-256 verified, polite client) and deleted after use. The publisher indexes come
from corpus/openwrt-index.lock.json (corpus/fetch_index.py).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from triadbom import __version__, config, scan  # noqa: E402
from triadbom import corpus_index as ci  # noqa: E402
from triadbom import corpus_openwrt as co  # noqa: E402
from triadbom.bench import collude, runner, score, truth  # noqa: E402
from triadbom.fetch import PoliteClient, cache_dir  # noqa: E402
from triadbom.unpack.openwrt import remove_tree  # noqa: E402

SCHEMA = "triadbom.rq2-collusion/1"


def handler(targets: dict, coll: dict, client, cache: Path):
    ocfg = co.load_config()

    def on_rootfs(base, root, bench, keys, now):
        t = targets[base]
        index = ci.load(ocfg, t["release"], t["subtarget"], cache, client)
        cfg, catalogue = config.load("rules"), config.load("algorithms")
        merged = collude.scoring(bench, coll)
        name = f"{base}.cdx.json"

        def preds(evidence, doc):
            body = scan.evaluate_rootfs(evidence, runner._parse(doc, name), cfg, now=now, publisher=index)
            return score.predictions(body["findings"], merged), body["evidence"]

        ev = scan.extract_rootfs(root, cfg)
        clean = truth.openwrt_bom(ev, cfg, catalogue, base)
        control, evidence = preds(ev, clean)
        rows = []
        for case in collude.cases(base, ev, clean, coll, cfg["integrity"]):
            copy_root = root.parent / f"{root.name}.case"
            try:
                runner._link_copy(root, copy_root)
                collude.apply(case, copy_root)
                got, _ = preds(scan.extract_rootfs(copy_root, cfg), case.bom)
            finally:
                remove_tree(copy_root)
            rows.append(collude.score_case(case, got, control, merged, coll))
        publisher = {k: v for k, v in (evidence["publisher_index"] or {}).items() if k != "sources"}
        flagged = sorted([r, subj] for (r, subj) in control if r in coll["new_rules"])
        return {"control": dict(score.control_row(base, control), new_rule_subjects=flagged), "cases": rows,
                "integrity": evidence["integrity"], "publisher": publisher}
    return on_rootfs


def result(records: list[dict], coll: dict, digest: str) -> dict:
    rows = [c for r in records for c in r.get("cases", [])]
    return {"schema": SCHEMA, "tool": {"name": "triadbom", "version": __version__}, "config": digest,
            "seed": coll["seed"], "samples": coll["samples"], "new_rules": coll["new_rules"],
            **collude.aggregate(rows, [r["control"] for r in records if "control" in r], coll),
            "per_base": [{"base": r["base"], "integrity": r.get("integrity"), "publisher": r.get("publisher"),
                          "control": r.get("control")} for r in records],
            "case_rows": [[c["base"], c["op"], c["k"], c["label"][1], c["before_alerted"], c["detected"],
                           c["verdict"], c["fp"]] for c in rows]}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", default="", help="run only the OpenWrt bases whose id contains this text")
    ap.add_argument("--dry-run", action="store_true", help="run, but do not write results/")
    args = ap.parse_args(argv)
    bench, coll = config.load("bench"), config.load("collusion")
    lock = json.loads((REPO / "corpus" / "openwrt.lock.json").read_text(encoding="utf-8"))
    targets = {runner.base_id(t): t for t in runner.openwrt_bases(bench, lock)}
    client, cache = PoliteClient(), cache_dir()
    digest = runner.config_digest({"bench": bench, "collusion": coll})
    records = runner.run(dict(bench, bases=dict(bench["bases"], havpe=False)), client, cache, only=args.only,
                         on_rootfs=handler(targets, coll, client, cache), store="collusion", digest=digest)
    out = result(records, coll, digest)
    print(json.dumps({k: out[k] for k in ("cases", "bases", "before_alerted", "after_detected", "control")}),
          file=sys.stderr)
    if not args.dry_run and not args.only:
        (REPO / "results" / "rq2_collusion.json").write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
        path = REPO / "results" / "rq2_bench.json"
        rq2 = json.loads(path.read_text(encoding="utf-8"))
        path.write_text(json.dumps(collude.attach(rq2, out, bench, coll), indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
