"""Held-out evaluation of the frozen rules (paper Sec. 5, RQ2): one run on bases never used during development.

    uv run python bench/run_heldout.py --write-lock openwrt|havpe   # pick the bases -> corpus/heldout.lock.json
    uv run python bench/run_heldout.py                # mutation cases + scan against the published documents
    uv run python bench/run_heldout.py --manual       # re-check a seeded sample of real findings with grep/sed/jq/openssl

Writes results/rq2_heldout.json and results/manual_sample.json. Images are downloaded once (SHA-256 verified,
polite client) and deleted after use; per-base records are cached, so a rerun resumes.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from triadbom import __version__, config, scan  # noqa: E402
from triadbom import corpus_havpe as ch  # noqa: E402
from triadbom import corpus_openwrt as co  # noqa: E402
from triadbom import corpus_scan as cs  # noqa: E402
from triadbom.bench import heldout, manual, runner  # noqa: E402
from triadbom.declared import claims  # noqa: E402
from triadbom.fetch import PoliteClient, cache_dir  # noqa: E402

LOCK = REPO / "corpus" / "heldout.lock.json"
RESULT = REPO / "results" / "rq2_heldout.json"
MANUAL = REPO / "results" / "manual_sample.json"


def _docs(t: dict, client, meta: Path) -> dict[str, Path | None]:
    sub = t["subtarget"].replace("/", "-")
    return {"bom": cs.cached_document(client, t["bom_url"], meta / t["release"] / f"{sub}.bom.cdx.json"),
            "profiles": cs.cached_document(client, t["profiles_url"], meta / t["release"] / f"{sub}.profiles.json")}


def write_lock(hcfg: dict, client, meta: Path, part: str) -> dict:
    """Lock the OpenWrt part or the Voice PE part (the GitHub API is rate limited; the parts can be written apart)."""
    lock = json.loads(LOCK.read_text(encoding="utf-8")) if LOCK.exists() else \
        {"schema": "triadbom.heldout-lock/1", "seed": hcfg["seed"], "targets": [], "havpe": []}
    if part == "openwrt":
        ocfg = co.load_config()
        dev = json.loads((REPO / "corpus" / "openwrt.lock.json").read_text(encoding="utf-8"))
        get = co.cached_profiles(client, heldout.release_config(ocfg, hcfg), meta)
        targets, missing = heldout.openwrt_targets(ocfg, hcfg, dev, get)
        lock.update(release=hcfg["openwrt"]["release"], missing_subtargets=missing, targets=targets)
    else:
        hv = ch.load_config()
        if set(hv["releases"]) & set(hcfg["havpe"]["releases"]):
            raise SystemExit("a held-out Voice PE release is in the development corpus")
        lock["havpe"] = ch.build_lock(client, dict(hv, releases=hcfg["havpe"]["releases"]))["releases"]
    LOCK.write_text(json.dumps(lock, indent=1) + "\n", encoding="utf-8")
    return lock


def frozen_state(hcfg: dict) -> dict:
    """The tag the rules were frozen at and whether any rule path changed since (git, at run time)."""
    tag = hcfg["frozen_tag"]
    commit = subprocess.run(["git", "rev-parse", f"{tag}^{{commit}}"], cwd=REPO, capture_output=True, text=True)
    diff = subprocess.run(["git", "diff", "--name-only", tag, "--", *hcfg["frozen_paths"]], cwd=REPO,
                          capture_output=True, text=True)
    return {"tag": tag, "commit": commit.stdout.strip() or None, "paths": hcfg["frozen_paths"],
            "changed_since_tag": sorted(diff.stdout.split()) if diff.returncode == 0 else None}


def run(hcfg: dict, lock: dict, client, cache: Path, only: str = "") -> list[dict]:
    bench = dict(config.load("bench"), seed=hcfg["seed"])
    by_base = {runner.base_id(t): t for t in lock["targets"]}
    cfg = config.load("rules")

    def on_rootfs(base, root, bench, keys, now):
        rec = runner.run_rootfs(base, root, bench, keys, now)
        t = by_base[base]
        paths = [p for p in _docs(t, client, cache / "meta").values() if p is not None]
        docs = [claims.load(p, t["sha256"], t["image"]) for p in paths]
        body = scan.evaluate_rootfs(scan.extract_rootfs(root, cfg), docs, cfg, now=now)
        rec["vendor"] = {"documents": [d.summary() for d in docs], "summary": scan.summarise(body["findings"]),
                         "findings": cs.compact_findings(body["findings"])}
        return rec
    return runner.run(bench, client, cache, log=lambda s: print(s, file=sys.stderr), on_rootfs=on_rootfs,
                      store="heldout", digest=runner.config_digest(bench), targets=lock["targets"],
                      entries=lock["havpe"], only=only)


def run_manual(hcfg: dict, lock: dict, records: list[dict], client, cache: Path) -> dict:
    mcfg = hcfg["manual"]
    candidates = manual.pool(records, mcfg["checks"])
    picked = manual.sample(candidates, hcfg["seed"], mcfg["size"])
    by_base = {runner.base_id(t): t for t in lock["targets"]}
    rows: list[dict] = []
    now = datetime.now(timezone.utc)
    for base in dict.fromkeys(p["base"] for p in picked):
        t = by_base[base]
        docs = _docs(t, client, cache / "meta")

        def on_rootfs(_t, result, base=base, t=t, docs=docs):
            for p in (p for p in picked if p["base"] == base):
                rows.append(manual.check(p, Path(result.rootfs), docs, mcfg, t["profile"], now))
        co.process(t, client, co.load_config(), cache / "work", on_rootfs=on_rootfs)
    agree = sum(r["agree"] for r in rows)
    return {"schema": "triadbom.manual-sample/1", "tool": {"name": "triadbom", "version": __version__},
            "seed": hcfg["seed"], "size": len(rows), "pool": len(candidates), "agree": agree,
            "disagree": len(rows) - agree, "method": mcfg["_comment"], "checked_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "samples": rows}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--write-lock", choices=("openwrt", "havpe"))
    ap.add_argument("--manual", action="store_true")
    ap.add_argument("--only", default="", help="run only the bases whose id contains this text (no result file)")
    args = ap.parse_args(argv)
    hcfg, client, cache = config.load("heldout"), PoliteClient(), cache_dir()
    if args.write_lock:
        lock = write_lock(hcfg, client, cache / "meta", args.write_lock)
        print(f"{len(lock['targets'])} OpenWrt targets, {len(lock['havpe'])} Voice PE", file=sys.stderr)
        return 0
    lock = json.loads(LOCK.read_text(encoding="utf-8"))
    records = run(hcfg, lock, client, cache, args.only)
    if args.only:
        return 0
    if args.manual:
        out = run_manual(hcfg, lock, records, client, cache)
        MANUAL.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
        print(f"manual: {out['agree']}/{out['size']} agree", file=sys.stderr)
        return 0
    bench = dict(config.load("bench"), seed=hcfg["seed"])
    dev = json.loads((REPO / "results" / "rq2_bench.json").read_text(encoding="utf-8"))
    dev_view = {k: dev[k] for k in ("seed", "cases", "bases", "detected", "macro")}
    dev_fp = sum(dev["fp_by_class"].values())
    dev_view.update(fp=dev_fp, recall_ci=heldout.wilson(dev["detected"], dev["cases"], hcfg["z"]),
                    precision_ci=heldout.wilson(dev["detected"], dev["detected"] + dev_fp, hcfg["z"]),
                    control_bases=dev["control"]["bases"],
                    control_flagged=dev["control"]["bases_with_consistency_finding"])
    out = heldout.summarise(records, bench, hcfg, frozen_state(hcfg), dev_view)
    out["tool"] = {"name": "triadbom", "version": __version__}
    out["lock"] = "corpus/heldout.lock.json"
    RESULT.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: out[k] for k in ("cases", "bases", "detected", "micro", "macro")}), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
