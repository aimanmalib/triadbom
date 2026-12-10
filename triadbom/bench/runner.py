"""Benchmark runner: fetch each base image once (verified), build its clean BOM, run the control and every case,
keep one record per base in the cache (resumable), and aggregate the records into ``results/rq2_bench.json``.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from triadbom import __version__, config, scan, scan_esp
from triadbom import corpus_havpe as ch
from triadbom import corpus_openwrt as co
from triadbom.bench import mutate, score, truth
from triadbom.declared import cyclonedx, esphome
from triadbom.evidence import certs, crypto, strings
from triadbom.unpack import unpack
from triadbom.unpack.openwrt import remove_tree

SCHEMA = "triadbom.rq2-bench/1"
REPO = Path(__file__).resolve().parent.parent.parent


def config_digest(bench: dict) -> str:
    return hashlib.sha256(json.dumps(bench, sort_keys=True).encode()).hexdigest()[:16]


def ops_for(bench: dict, family: str, kind: str) -> list[str]:
    return [op for op, spec in bench["operators"].items() if family in spec["applies"] and spec["kind"] == kind]


def openwrt_bases(bench: dict, lock: dict) -> list[dict]:
    """First locked target per subtarget of the release, then the second of each ``openwrt_extra`` subtarget."""
    rel = bench["bases"]["openwrt_release"]
    by_sub: dict[str, list[dict]] = {}
    for t in lock["targets"]:
        if t["release"] == rel:
            by_sub.setdefault(t["subtarget"], []).append(t)
    picked = [targets[0] for targets in by_sub.values()]
    picked += [by_sub[s][1] for s in bench["bases"]["openwrt_extra"] if len(by_sub.get(s, [])) > 1]
    return picked


def base_id(target: dict) -> str:
    return f"openwrt-{target['release']}-{target['subtarget'].replace('/', '-')}-{target['profile']}"


def _parse(doc: dict, name: str):
    return [cyclonedx.parse(doc, name, hashlib.sha256(json.dumps(doc, sort_keys=True).encode()).hexdigest())]


def _link_copy(src: Path, dst: Path) -> None:
    def link(a, b):
        try:
            os.link(a, b)
        except OSError:
            shutil.copy2(a, b)
    shutil.copytree(src, dst, symlinks=True, copy_function=link)


def run_rootfs(base: str, root: Path, bench: dict, keys: mutate.Keys, now: datetime) -> dict[str, Any]:
    """Control + M cases on one extraction; E cases on a hard-linked copy with the artefact written anew."""
    cfg, catalogue = config.load("rules"), config.load("algorithms")
    started = time.monotonic()
    ev = scan.extract_rootfs(root, cfg)
    extract_s = time.monotonic() - started
    clean = truth.openwrt_bom(ev, cfg, catalogue, base)
    name = f"{base}.cdx.json"

    def preds(evidence, doc) -> dict:
        body = scan.evaluate_rootfs(evidence, _parse(doc, name), cfg, now=now)
        return score.predictions(body["findings"], bench)

    control = preds(ev, clean)
    taken = set(ev.db.provider_index()) | set(ev.db.packages)
    rows = []
    for case in mutate.declared_cases(base, clean, ops_for(bench, "openwrt", "declared"), bench, cfg, catalogue, taken):
        t0 = time.monotonic()
        rows.append(dict(score.score_case(case, preds(ev, case.bom), control, bench), s=round(time.monotonic() - t0, 3)))
    for case in mutate.inject_cases(base, ops_for(bench, "openwrt", "inject"), bench, keys, now):
        t0 = time.monotonic()
        copy_root = root.parent / f"{root.name}.case"
        try:
            _link_copy(root, copy_root)
            target = copy_root / case.inject[0].lstrip("/")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.unlink(missing_ok=True)
            target.write_bytes(case.inject[1])
            found = preds(scan.extract_rootfs(copy_root, cfg), clean)
        finally:
            remove_tree(copy_root)
        rows.append(dict(score.score_case(case, found, control, bench), s=round(time.monotonic() - t0, 3)))
    return {"control": score.control_row(base, control), "cases": rows, "clean_components": len(clean["components"]),
            "extract_s": round(extract_s, 3), "total_s": round(time.monotonic() - started, 3)}


def run_esp(base: str, image: Path, release_paths: list[Path], licenses: dict, bench: dict, keys: mutate.Keys,
            now: datetime) -> dict[str, Any]:
    """Control + M/E cases for an ESP32 application image; E cases append the artefact to a copy of the image."""
    cfg, catalogue, policy = config.load("rules"), config.load("algorithms"), config.load("policy")
    started = time.monotonic()
    data = image.read_bytes()
    shown, digest = "/" + image.name, hashlib.sha256(data).hexdigest()
    found = crypto.scan_blob(data, catalogue, shown, digest)
    cert_list, key_list = certs.scan_bytes(data, shown, digest, catalogue["files"])
    runtime = strings.contains_any(data, cfg["ai"]["runtime"]["binary_strings"], shown, digest, cfg["ai"]["runtime"]["name"])
    clean = truth.esp_bom(found, cert_list, key_list, runtime is not None, cfg, catalogue, base)
    release = truth.complete_release(esphome.load(release_paths, licenses), policy, bench["metadata_fill"])
    name = f"{base}.cdx.json"
    tmp = Path(tempfile.mkdtemp(prefix="triadbench-"))
    try:
        def analyse(img: Path, doc: dict, rel) -> dict:
            return scan_esp.analyse(img, unpack(img, tmp / "unpack"), rel, _parse(doc, name))

        body = analyse(image, clean, release)
        control = score.predictions(body["findings"], bench)
        embedded = {m["sha256"] for m in body["evidence"]["models"]}
        rows = []
        cases = mutate.declared_cases(base, clean, ops_for(bench, "havpe", "declared"), bench, cfg, catalogue, set())
        cases += mutate.release_cases(base, release, embedded, policy, bench, ops_for(bench, "havpe", "release"))
        for case in cases:
            t0 = time.monotonic()
            got = score.predictions(analyse(image, case.bom or clean, case.release or release)["findings"], bench)
            rows.append(dict(score.score_case(case, got, control, bench), s=round(time.monotonic() - t0, 3)))
        for case in mutate.inject_cases(base, ops_for(bench, "havpe", "inject"), bench, keys, now, shown):
            t0 = time.monotonic()
            copy = tmp / "case" / image.name
            copy.parent.mkdir(parents=True, exist_ok=True)
            copy.write_bytes(data + bytes(16) + case.inject[1])
            got = score.predictions(analyse(copy, clean, release)["findings"], bench)
            rows.append(dict(score.score_case(case, got, control, bench), s=round(time.monotonic() - t0, 3)))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return {"control": score.control_row(base, control), "cases": rows, "clean_components": len(clean["components"]),
            "total_s": round(time.monotonic() - started, 3)}


def _record_path(cache: Path, base: str, store: str = "bench") -> Path:
    return cache / store / f"{base}.json"


def _cached(path: Path, digest: str) -> dict | None:
    if not path.exists():
        return None
    rec = json.loads(path.read_text(encoding="utf-8"))
    return rec if rec.get("config") == digest and rec.get("tool") == __version__ else None


def _store(path: Path, rec: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(rec, sort_keys=True) + "\n", encoding="utf-8")


def run(bench: dict, client, cache: Path, log: Callable[[str], None] = print,
        limit: int | None = None, only: str = "", on_rootfs: Callable = None, on_esp: Callable = None,
        store: str = "bench", digest: str | None = None, shard: tuple[int, int] = (0, 1),
        targets: list[dict] | None = None, entries: list[dict] | None = None) -> list[dict]:
    """Every base (resumable from the cache); returns the per-base records. ``on_rootfs``/``on_esp`` replace
    the TriadBOM handlers (same arguments as ``run_rootfs``/``run_esp``): the baselines reuse the same bases.
    ``targets``/``entries`` replace the development OpenWrt targets and Voice PE releases (held-out run)."""
    on_rootfs, on_esp = on_rootfs or run_rootfs, on_esp or run_esp
    digest = digest or config_digest(bench)
    keys = mutate.Keys(bench)
    now = datetime.now(timezone.utc)
    records = []
    ocfg = co.load_config()
    if targets is None:
        lock = json.loads((REPO / "corpus" / "openwrt.lock.json").read_text(encoding="utf-8"))
        targets = openwrt_bases(bench, lock)
    if entries is None:
        entries = json.loads((REPO / "corpus" / "havpe.lock.json").read_text(encoding="utf-8"))["releases"] \
            if bench["bases"]["havpe"] else []
    todo = [("openwrt", t, base_id(t)) for t in targets] + [("havpe", e, f"havpe-{e['tag']}") for e in entries]
    todo = [t for i, t in enumerate(todo) if only in t[2] and i % shard[1] == shard[0]]
    for family, item, base in todo[:limit]:
        path = _record_path(cache, base, store)
        rec = _cached(path, digest)
        if rec is None:
            if family == "openwrt":
                out: dict[str, Any] = {}

                def got_rootfs(t, result, base=base, out=out):
                    if result.verifiable and result.rootfs:
                        out.update(on_rootfs(base, Path(result.rootfs), bench, keys, now))
                co.process(item, client, ocfg, cache / "work", on_rootfs=got_rootfs)
                body = out
            else:
                work = cache / "havpe"
                rel_base = ch.fetch_release(item, client, work)
                paths = [rel_base / "docs" / item["manifest"]["name"], rel_base / "docs" / item["yaml"]["name"]]
                paths += [rel_base / "models" / m["id"] / m["manifest"]["name"] for m in item["models"]]
                licenses = {m["manifest"]["name"]: m["license"] for m in item["models"] if m.get("license")}
                try:
                    body = on_esp(base, rel_base / "image" / item["image"]["name"], paths, licenses, bench, keys, now)
                finally:
                    shutil.rmtree(rel_base / "image", ignore_errors=True)
            rec = {"base": base, "family": family, "config": digest, "tool": __version__, **body}
            _store(path, rec)
        log(f"{base}: {len(rec.get('cases', []))} cases, "
            f"{sum(c['detected'] for c in rec.get('cases', []))} detected")
        records.append(rec)
    return records


def result(records: list[dict], bench: dict) -> dict[str, Any]:
    cases = [c for r in records for c in r.get("cases", [])]
    controls = [r["control"] for r in records if "control" in r]
    timing = sorted(r["total_s"] for r in records if "total_s" in r)
    return {"schema": SCHEMA, "tool": {"name": "triadbom", "version": __version__}, "config": config_digest(bench),
            "seed": bench["seed"], "samples": bench["samples"],
            "base_ids": [r["base"] for r in records], "unusable_bases": [r["base"] for r in records if "cases" not in r],
            **score.aggregate(cases, controls, bench),
            "timing_s": {"bases": len(timing), "sum": round(sum(timing), 3),
                         "median_per_base": timing[len(timing) // 2] if timing else None}}


def case_rows(records: list[dict]) -> list[list]:
    """One compact row per case: base, operator, sample, label rule, label subject, detected, verdict, false positives."""
    return [[c["base"], c["op"], c["k"], c["label"][0], c["label"][1], c["detected"], c["verdict"], c["fp"]]
            for r in records for c in r.get("cases", [])]


REQUIRED = ("seed", "samples", "bases", "operators", "subjects", "scored_verdicts", "consistency_rules")


def cli(args, msg) -> int:
    """``triadbom bench``: run the benchmark (downloads the bases once, resumable) and write the result."""
    from triadbom.fetch import PoliteClient, cache_dir

    path = args.config or config.DATA_DIR / "bench.json"
    try:
        bench = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        bench = {}
    missing = [k for k in REQUIRED if k not in bench]
    if missing:
        print(msg("bench.bad_config", path=path, keys=", ".join(missing)), file=sys.stderr)
        return 2  # same code as cli.EXIT_INPUT
    records = run(bench, PoliteClient(), cache_dir(), log=lambda line: print(line, file=sys.stderr))
    out = result(records, bench)
    text = json.dumps(out, indent=2) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8")
        print(msg("bench.written", path=args.output, cases=out["cases"], detected=out["detected"]), file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0
