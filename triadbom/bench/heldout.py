"""Held-out evaluation (paper Sec. 5, RQ2): the frozen rules run once on bases never used during development.

The lock (``corpus/heldout.lock.json``) picks one OpenWrt device per sub-target of a release that the development
corpus never used, by a seeded hash among the profiles that no development release used, plus Voice PE releases
outside ``corpus/havpe.json``. The summary adds Wilson score intervals and lists every miss and false positive.
"""

from __future__ import annotations

import hashlib
import math
from typing import Any, Callable

from triadbom import corpus_openwrt as co
from triadbom.bench import score

SCHEMA = "triadbom.rq2-heldout/1"


def pick_profiles(ids: list[str], seed: int, subtarget: str, exclude: set[str], k: int) -> list[str]:
    """Up to k profile ids not in ``exclude``, ordered by a seeded hash (deterministic, order independent)."""
    cands = [i for i in ids if i not in exclude]
    return sorted(cands, key=lambda i: hashlib.sha256(f"{seed}|{subtarget}|{i}".encode()).hexdigest())[:k]


def release_config(ocfg: dict, hcfg: dict) -> dict:
    """The corpus configuration with the held-out release's download host (when it differs)."""
    return dict(ocfg, base_url=hcfg["openwrt"].get("base_url", ocfg["base_url"]))


def openwrt_targets(ocfg: dict, hcfg: dict, dev_lock: dict,
                    get_profiles: Callable[[str, str], dict | None]) -> tuple[list[dict], list[str]]:
    """Targets of the held-out release (one per development sub-target) and the sub-targets it does not publish."""
    rel, seed = hcfg["openwrt"]["release"], hcfg["seed"]
    ocfg = release_config(ocfg, hcfg)
    used: dict[str, set[str]] = {}
    for t in dev_lock["targets"] + dev_lock.get("comparison", []):
        used.setdefault(t["subtarget"], set()).add(t["profile"])
    out, missing = [], []
    for sub in ocfg["subtargets"]:
        doc = get_profiles(rel, sub)
        if doc is None:
            missing.append(sub)
            continue
        eligible = [t.profile for t in co.plan_subtarget(dict(ocfg, max_devices_per_subtarget=10 ** 6), rel, sub, doc)]
        pids = pick_profiles(eligible, seed, sub, used.get(sub, set()), hcfg["openwrt"]["per_subtarget"])
        if not pids:
            missing.append(sub)
            continue
        out += [t.to_dict() for t in co.plan_subtarget(ocfg, rel, sub, doc, only=pids)]
    return out, missing


def wilson(k: int, n: int, z: float) -> list[float] | None:
    """Wilson score interval for k successes out of n (None when n = 0)."""
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]


def with_intervals(per_class: dict[str, dict], z: float) -> dict[str, dict]:
    out = {}
    for rule, m in per_class.items():
        out[rule] = dict(m, recall_ci=wilson(m["tp"], m["tp"] + m["fn"], z),
                         precision_ci=wilson(m["tp"], m["tp"] + m["fp"], z))
    return out


def errors(cases: list[dict]) -> dict[str, list]:
    """Every missed label and every false positive, one row each, for the error analysis."""
    missed = [{"base": c["base"], "op": c["op"], "k": c["k"], "label": c["label"]} for c in cases if not c["detected"]]
    fps = [{"base": c["base"], "op": c["op"], "k": c["k"], "label": c["label"], "fp": f}
           for c in cases for f in c["fp"]]
    return {"missed": missed, "false_positives": fps}


def vendor_summary(records: list[dict]) -> dict[str, Any]:
    """Findings of the held-out OpenWrt images against their own published documents, by rule and verdict."""
    by_rule: dict[str, dict[str, int]] = {}
    images = 0
    for r in records:
        vendor = r.get("vendor")
        if not vendor:
            continue
        images += 1
        for key, group in vendor["findings"].items():
            rule, verdict = key.split("/")[:2]
            slot = by_rule.setdefault(rule, {})
            slot[verdict] = slot.get(verdict, 0) + len(group["rows"])
    return {"images": images, "by_rule": dict(sorted(by_rule.items()))}


def summarise(records: list[dict], bench: dict, hcfg: dict, frozen: dict, dev: dict | None) -> dict[str, Any]:
    cases = [c for r in records for c in r.get("cases", [])]
    controls = [r["control"] for r in records if "control" in r]
    agg = score.aggregate(cases, controls, bench)
    z = hcfg["z"]
    tp = sum(m["tp"] for m in agg["per_class"].values())
    fn = sum(m["fn"] for m in agg["per_class"].values())
    fp = sum(agg["fp_by_class"].values())  # a false positive may be of a rule no case is labelled with
    micro = {"tp": tp, "fp": fp, "fn": fn,
             "precision": round(tp / (tp + fp), 4) if tp + fp else None,
             "recall": round(tp / (tp + fn), 4) if tp + fn else None,
             "precision_ci": wilson(tp, tp + fp, z), "recall_ci": wilson(tp, tp + fn, z)}
    p, r = micro["precision"], micro["recall"]
    micro["f1"] = round(2 * p * r / (p + r), 4) if p and r else 0.0
    ctrl = agg["control"]
    return {
        "schema": SCHEMA, "frozen": frozen, "seed": hcfg["seed"], "samples": bench["samples"], "z": z,
        "interval": {"method": "wilson", "confidence": 0.95},
        "base_ids": [r["base"] for r in records], "unusable_bases": [r["base"] for r in records if "cases" not in r],
        "cases": agg["cases"], "operators": agg["operators"], "bases": agg["bases"], "detected": agg["detected"],
        "micro": micro, "macro": agg["macro"], "per_class": with_intervals(agg["per_class"], z),
        "per_operator": agg["per_operator"], "fp_by_class": agg["fp_by_class"],
        "control": dict(ctrl, fpr_ci=wilson(ctrl["bases_with_consistency_finding"], ctrl["bases"], z)),
        "errors": errors(cases),
        "vendor_documents": vendor_summary(records),
        "development": dev,
    }
