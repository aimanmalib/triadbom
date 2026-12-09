"""Scoring of the mutation benchmark: findings -> (rule, subject) predictions -> P/R/F1 per class.

A case's prediction set is compared with the control (the clean BOM on the same base): only predictions that
are new are attributed to the mutation. A case is detected when its label is among the new predictions. New
predictions that are neither the label nor a side effect the operator declares (``data/bench.json``) are
false positives of their own class. Findings on the clean BOM itself are reported as the control rate.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any, Iterable

from triadbom.model import CONFIRMED


def _subjects(params: dict, spec: dict) -> list[str]:
    if "join" in spec:
        parts = [str(params.get(p, "")) for p in spec["params"]]
        return [spec["join"].join(parts)] if all(parts) else []
    head = next((str(params[p]) for p in spec["params"] if params.get(p) not in (None, "")), "")
    if not head:
        return []
    if "each" in spec:
        fields = [x.strip() for x in str(params.get(spec["each"], "")).split(",") if x.strip()]
        fields = fields or ([spec["fallback_field"]] if spec.get("fallback_field") else [])
        return [f"{head}:{x}" for x in fields]
    return [head]


def predictions(findings: Iterable, bench: dict) -> dict[tuple[str, str], str]:
    """(rule, subject) -> strongest verdict, for the scored verdicts and the rules with a subject rule."""
    out: dict[tuple[str, str], str] = {}
    for f in findings:
        spec = bench["subjects"].get(f.rule_id)
        if spec is None or f.verdict not in bench["scored_verdicts"]:
            continue
        for subject in _subjects(f.params, spec):
            key = (f.rule_id, subject)
            if out.get(key) != CONFIRMED:
                out[key] = f.verdict
    return out


def score_case(case, preds: dict, control: dict, bench: dict) -> dict[str, Any]:
    op = bench["operators"][case.op]
    new = {k: v for k, v in preds.items() if k not in control}
    label = tuple(case.label)
    fps = sorted(k for k in new if k != label and k[0] not in op["side_effects"])
    return {"base": case.base, "op": case.op, "k": case.k, "label": list(label),
            "detected": label in new, "verdict": new.get(label), "fp": [list(k) for k in fps],
            "side_effects": sum(1 for k in new if k != label and k[0] in op["side_effects"])}


def _prf(tp: int, fp: int, fn: int) -> dict[str, Any]:
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    f1 = 2 * p * r / (p + r) if p and r else (0.0 if p is not None and r is not None else None)
    return {"tp": tp, "fp": fp, "fn": fn, "precision": _round(p), "recall": _round(r), "f1": _round(f1)}


def _round(x):
    return None if x is None else round(x, 4)


def aggregate(cases: list[dict], controls: list[dict], bench: dict) -> dict[str, Any]:
    """Per-class and per-operator metrics, macro averages, and the control rate."""
    tp, fn, fp, tp_conf = Counter(), Counter(), Counter(), Counter()
    per_op: dict[str, Counter] = defaultdict(Counter)
    for c in cases:
        rule = c["label"][0]
        per_op[c["op"]]["cases"] += 1
        if c["detected"]:
            tp[rule] += 1
            per_op[c["op"]]["detected"] += 1
            if c["verdict"] == CONFIRMED:
                tp_conf[rule] += 1
                per_op[c["op"]]["confirmed"] += 1
        else:
            fn[rule] += 1
        for rule_fp, _ in c["fp"]:
            fp[rule_fp] += 1
        per_op[c["op"]]["fp"] += len(c["fp"])
    classes = sorted(set(tp) | set(fn))
    per_class = {r: dict(_prf(tp[r], fp[r], fn[r]), confirmed=tp_conf[r]) for r in classes}
    f1s = [m["f1"] for m in per_class.values() if m["f1"] is not None]
    rs = [m["recall"] for m in per_class.values() if m["recall"] is not None]
    ps = [m["precision"] for m in per_class.values() if m["precision"] is not None]
    consistency = set(bench["consistency_rules"])
    ctrl_rows = [{"base": c["base"], "findings": c["findings"]} for c in controls]
    flagged = [c for c in controls if any(r in consistency for r in c["findings"])]
    flagged_conf = [c for c in controls if any(r in consistency for r in c.get("confirmed", {}))]
    return {
        "cases": len(cases),
        "operators": len(per_op),
        "bases": len({c["base"] for c in cases}),
        "detected": sum(c["detected"] for c in cases),
        "per_class": per_class,
        "macro": {"precision": _round(sum(ps) / len(ps)) if ps else None,
                  "recall": _round(sum(rs) / len(rs)) if rs else None,
                  "f1": _round(sum(f1s) / len(f1s)) if f1s else None},
        "per_operator": {op: {"text": bench["operators"][op]["text"], "label": bench["operators"][op]["label"],
                              **dict(v), "recall": _round(v["detected"] / v["cases"])}
                         for op, v in sorted(per_op.items(), key=lambda kv: (kv[0][0], int(kv[0][1:])))},
        "fp_by_class": dict(sorted(fp.items())),
        "control": {"bases": len(controls),
                    "bases_with_consistency_finding": len(flagged),
                    "fpr": _round(len(flagged) / len(controls)) if controls else None,
                    "bases_with_confirmed_consistency_finding": len(flagged_conf),
                    "fpr_confirmed": _round(len(flagged_conf) / len(controls)) if controls else None,
                    "per_base": ctrl_rows},
    }


def control_row(base: str, preds: dict) -> dict[str, Any]:
    """Counts of the control (clean BOM) predictions by rule, all scored verdicts and CONFIRMED only."""
    return {"base": base, "findings": dict(Counter(r for r, _ in preds)),
            "confirmed": dict(Counter(r for (r, _), v in preds.items() if v == CONFIRMED))}
