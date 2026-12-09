"""Materialise the benchmark cases of one unpacked root filesystem, for inspection or for a baseline tool.

    uv run python bench/mutate.py --list
    uv run python bench/mutate.py ROOTFS --out DIR [--base ID]

Writes DIR/clean.cdx.json, one DIR/<op>-<k>.cdx.json per declared mutation (M1-M10), one DIR/<op>-<k>.bin per
injected artefact (E1-E4, with the image path it goes to in labels.json) and DIR/labels.json. Operators, seeds
and samples come from data/bench.json; the same seed gives the same cases as bench/run_bench.py.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from triadbom import config, scan  # noqa: E402
from triadbom.bench import mutate, runner, truth  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("rootfs", nargs="?", type=Path)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--base", default="", help="base id used to seed the choices (default: the folder name)")
    ap.add_argument("--list", action="store_true", help="print the operators and exit")
    args = ap.parse_args(argv)
    bench, cfg, catalogue = config.load("bench"), config.load("rules"), config.load("algorithms")
    if args.list or args.rootfs is None:
        for op, spec in bench["operators"].items():
            print(f"{op:4} {spec['label']:4} {','.join(spec['applies']):13} {spec['text']}")
        return 0
    if args.out is None:
        ap.error("--out is required with ROOTFS")
    base = args.base or args.rootfs.name
    ev = scan.extract_rootfs(args.rootfs, cfg)
    clean = truth.openwrt_bom(ev, cfg, catalogue, base)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "clean.cdx.json").write_text(json.dumps(clean, indent=1) + "\n", encoding="utf-8")
    taken = set(ev.db.provider_index()) | set(ev.db.packages)
    cases = mutate.declared_cases(base, clean, runner.ops_for(bench, "openwrt", "declared"), bench, cfg, catalogue, taken)
    cases += mutate.inject_cases(base, runner.ops_for(bench, "openwrt", "inject"), bench, mutate.Keys(bench),
                                 datetime.now(timezone.utc))
    labels = []
    for case in cases:
        stem = f"{case.op}-{case.k}"
        if case.bom is not None:
            (args.out / f"{stem}.cdx.json").write_text(json.dumps(case.bom, indent=1) + "\n", encoding="utf-8")
        else:
            (args.out / f"{stem}.bin").write_bytes(case.inject[1])
        labels.append({"case": stem, "op": case.op, "label": list(case.label), "note": case.note,
                       **({"inject_path": case.inject[0]} if case.inject else {})})
    (args.out / "labels.json").write_text(json.dumps(labels, indent=1) + "\n", encoding="utf-8")
    print(f"{len(cases)} cases -> {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
