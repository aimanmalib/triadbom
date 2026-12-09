"""RQ1 real-world audit (paper Sec. 5): one corpus image per fresh process, so the peak resident memory of each scan is
measured on its own, and the aggregation of the evidence records with the Voice PE releases into ``results/rq1.json``.
"""

from __future__ import annotations

import resource
import sys
from collections import Counter
from typing import Any

from triadbom import config, corpus_scan as cs, corpus_validate as cv
from triadbom.model import CONFIRMED


def scan_one(target: dict, evidence_root: str, validate: bool = True) -> dict[str, Any]:
    """Worker entry point (runs in a spawned process): scan one image, add peak RSS, write its record."""
    from pathlib import Path

    from triadbom import corpus_openwrt as co
    from triadbom.fetch import PoliteClient, cache_dir

    bcfg = config.load("baselines")
    validator = (lambda findings, root: cv.validate(findings, root, bcfg)) if validate else None
    rec = cs.scan_target(target, PoliteClient(), co.load_config(), co.default_work(), cache_dir() / "meta",
                         validator=validator)
    if validator is not None:
        rec.setdefault("validation", {"rows": []})["tools"] = cv.tool_versions(bcfg)
    # ru_maxrss is KiB on Linux; children = unsquashfs and the second-tool CLIs
    rec["memory_mib"] = {"scanner": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1),
                         "children": round(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024, 1),
                         "platform": sys.platform}
    cs.write_record(cs.evidence_path(Path(evidence_root), target), rec)
    return rec


def by_bom(findings_by_rule: dict[str, dict[str, int]], verdict: str | None = None) -> dict[str, int]:
    """Finding counts per BOM layer (sbom/cbom/aibom/cross/doc) using the rule table in data/rules.json."""
    rules = config.load("rules")["rules"]
    out: Counter = Counter()
    for rule, verdicts in findings_by_rule.items():
        layer = rules.get(rule, {}).get("bom", "other")
        out[layer] += verdicts.get(verdict, 0) if verdict else sum(verdicts.values())
    return dict(sorted(out.items()))


def by_taxonomy(findings_by_rule: dict[str, dict[str, int]]) -> dict[str, dict[str, int]]:
    rules = config.load("rules")["rules"]
    out: dict[str, Counter] = {}
    for rule, verdicts in findings_by_rule.items():
        out.setdefault(rules.get(rule, {}).get("taxonomy", rule), Counter()).update(verdicts)
    return {k: dict(sorted(v.items())) for k, v in sorted(out.items())}


def images_with(records: list[dict], rule: str, verdict: str = CONFIRMED) -> int:
    return sum(rec["summary"]["by_rule"].get(rule, {}).get(verdict, 0) > 0 for rec in records)


def release_comparison(records: list[dict], old: str, new: str, subtarget: str) -> dict[str, Any]:
    """Same devices in two releases: per-image metrics side by side (keyed by profile)."""
    pick = {r: {rec["target"]["profile"]: rec for rec in records
                if rec["target"]["release"] == r and rec["target"]["subtarget"] == subtarget} for r in (old, new)}
    common = sorted(set(pick[old]) & set(pick[new]))
    out: dict[str, Any] = {"subtarget": subtarget, "devices": len(common), "releases": {}}
    for r in (old, new):
        recs = [pick[r][p] for p in common]
        out["releases"][r] = {
            "package_db": dict(Counter((rec["evidence"].get("package_db") or {}).get("kind") or "none" for rec in recs)),
            "findings_by_rule": cs.aggregate(recs)["findings_by_rule"] if recs else {},
            "per_image_median": {k: v.get("median") for k, v in cs.aggregate(recs)["per_image"].items()} if recs else {},
        }
    return out


def havpe_summary(havpe: dict) -> dict[str, Any]:
    rel = []
    total: dict[str, Counter] = {}
    for r in havpe["releases"]:
        rel.append({k: r.get(k) for k in ("release", "esphome_version", "idf_version", "embedded_models",
                                          "declared_models", "matched_models")} |
                   {"findings_by_rule": r["summary"]["by_rule"], "elapsed_s": r.get("elapsed_s")})
        for rule, verdicts in r["summary"]["by_rule"].items():
            total.setdefault(rule, Counter()).update(verdicts)
    by_rule = {k: dict(sorted(v.items())) for k, v in sorted(total.items())}
    return {"releases": rel, "findings_by_rule": by_rule, "by_bom": by_bom(by_rule)}


def build(records: list[dict], havpe: dict, plan: dict, sample_size: int) -> dict[str, Any]:
    """The RQ1 result; every number is counted from the records."""
    primary = [r for r in records if r["target"]["release"] == plan["release"]]
    agg = cs.aggregate(primary)
    cmp_cfg = plan["comparison"]
    validated = [r for r in records if r.get("validation")]
    return {
        "schema": "triadbom.rq1/1",
        # corpus-wide totals (every release scanned); the per-release figures are under "openwrt"
        "images": len(records),
        "subtargets": len({r["target"]["subtarget"] for r in records}),
        "releases": sorted({r["target"]["release"] for r in records}),
        "openwrt": {
            "release": plan["release"],
            **{k: agg[k] for k in ("images", "subtargets", "unverifiable_images", "images_with_undeclared_accuracy_gap",
                                   "images_with_any_s1", "findings_by_rule", "per_image", "per_subtarget")},
            "by_bom": by_bom(agg["findings_by_rule"]),
            "by_bom_confirmed": by_bom(agg["findings_by_rule"], CONFIRMED),
            "by_taxonomy": by_taxonomy(agg["findings_by_rule"]),
            "images_with_confirmed": {rule: images_with(primary, rule) for rule in sorted(agg["findings_by_rule"])},
            "crypto_evidence_median": _medians([r["evidence"].get("crypto", {}) for r in primary]),
        },
        "release_comparison": release_comparison(records, cmp_cfg["old"], plan["release"], cmp_cfg["subtarget"]),
        "voice_pe": havpe_summary(havpe),
        "validation": {
            "method": "each CONFIRMED S1/S3a/S3b finding re-derived with Syft and each C2/C3/C5 finding with the "
                      "openssl CLI on the same unpacked image",
            "tools": next((r["validation"].get("tools") for r in validated if r["validation"].get("tools")), {}),
            "images": len(validated),
            "errors": sum(bool(r["validation"].get("error")) for r in validated),
            "agreement": cv.agreement(validated),
            "sample_size": sample_size,
            "sample": cv.sample(validated, sample_size),
        },
    }


def _medians(rows: list[dict[str, Any]]) -> dict[str, float]:
    import statistics
    keys = sorted({k for r in rows for k, v in r.items() if isinstance(v, (int, float))})
    return {k: statistics.median([r.get(k, 0) for r in rows]) for k in keys} if rows else {}
