"""Colluding-database operators (paper Sec. 5, RQ2 extension): the SBOM and the image's own package database are
edited together, so the v1 S rules, which trust that database, see two documents that agree.

CD1 hides a package: its component and dependency edges leave the SBOM and its record leaves the database; its
files stay on disk. CD2 declares a later upstream version in both. Each case is scored twice on the same findings:
``before`` keeps only the v1 rules, ``after`` keeps every rule.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from triadbom.bench import mutate, score, truth
from triadbom.evidence import integrity
from triadbom.evidence.packages import APK_DB


@dataclass
class DbCase:
    base: str
    op: str
    k: int
    label: tuple[str, str]
    bom: dict
    package: str
    version: str | None  # CD2: the version written into the database; None = remove the record


def scoring(bench: dict, coll: dict) -> dict:
    """``bench`` with the collusion operators and the subject rules of the new rules added (for score.*)."""
    return dict(bench, operators=dict(bench["operators"], **coll["operators"]),
                subjects=dict(bench["subjects"], **coll["subjects"]))


def _drop_component(doc: dict, name: str) -> dict:
    doc = truth.clone(doc)
    ref = truth.package_ref(name)
    doc["components"] = [c for c in doc["components"] if c.get("bom-ref") != ref]
    doc["dependencies"] = [d for d in doc["dependencies"] if d["ref"] != ref]
    for d in doc["dependencies"]:
        d["dependsOn"] = [x for x in d["dependsOn"] if x != ref]
    return doc


def _set_version(doc: dict, name: str, version: str) -> dict:
    doc = truth.clone(doc)
    for c in doc["components"]:
        if c.get("bom-ref") == truth.package_ref(name):
            c["version"] = version
            if "purl" in c:
                c["purl"] = f"{c['purl'].split('@', 1)[0]}@{version}"
    return doc


def cases(base: str, ev, clean: dict, coll: dict, icfg: dict) -> list[DbCase]:
    """CD1/CD2 cases of one base. CD1 candidates own at least one code file; CD2 candidates have a version
    whose first number can be raised. apk databases only (every benchmark base is OpenWrt 25.12.6)."""
    if ev.db.kind != "apk":
        return []
    code = set(integrity.executable_files(ev.root, icfg))
    declared = {c["name"] for c in clean["components"] if str(c.get("bom-ref", "")).startswith("pkg:")}
    pkgs = sorted((p for p in ev.db.packages.values() if p.name in declared), key=lambda p: p.name)
    out: list[DbCase] = []
    n = coll["samples"]
    for op in coll["operators"]:
        rng = mutate.rng_for(coll["seed"], base, op)
        if op == "CD1":
            owned = {p.name: sorted(set(p.files) & code) for p in pkgs}
            for k, name in enumerate(mutate._pick(rng, [p for p, f in owned.items() if f], n)):
                out.append(DbCase(base, op, k, ("S8", owned[name][0]), _drop_component(clean, name), name, None))
        else:
            cands = [p for p in pkgs if mutate.bump_upstream(p.version)]
            for k, pkg in enumerate(mutate._pick(rng, cands, n)):
                new = mutate.bump_upstream(pkg.version)
                out.append(DbCase(base, op, k, ("S11", pkg.name), _set_version(clean, pkg.name, new), pkg.name, new))
    return out


def rewrite_apk_db(data: bytes, name: str, version: str | None) -> bytes:
    """The apk installed database with ``name``'s record removed (version None) or its ``V:`` line replaced."""
    out = []
    for record in data.split(b"\n\n"):
        lines = record.split(b"\n")
        if f"P:{name}".encode() in lines:
            if version is None:
                continue
            lines = [f"V:{version}".encode() if ln.startswith(b"V:") else ln for ln in lines]
        out.append(b"\n".join(lines))
    return b"\n\n".join(out)


def apply(case: DbCase, root: Path) -> None:
    """Write the colluding database into ``root`` (a hard-linked copy: the file is replaced, not edited)."""
    path = root / APK_DB
    data = rewrite_apk_db(path.read_bytes(), case.package, case.version)
    path.unlink()
    path.write_bytes(data)


def score_case(case: DbCase, preds: dict, control: dict, bench: dict, coll: dict) -> dict[str, Any]:
    """After = every rule; before = the same predictions without the new rules (the v1 rule set)."""
    new_rules = set(coll["new_rules"])
    after = score.score_case(case, preds, control, bench)
    old = {k: v for k, v in preds.items() if k[0] not in new_rules}
    alerted = sorted({k[0] for k in old if k not in control})
    return dict(after, before_alerted=bool(alerted), before_rules=alerted)


def aggregate(rows: list[dict], controls: list[dict], coll: dict) -> dict[str, Any]:
    per_op: dict[str, Counter] = defaultdict(Counter)
    for r in rows:
        c = per_op[r["op"]]
        c["cases"] += 1
        c["before_alerted"] += r["before_alerted"]
        c["after_detected"] += r["detected"]
        c["after_confirmed"] += r["verdict"] == "CONFIRMED"
        c["fp"] += len(r["fp"])
    new_rules = set(coll["new_rules"])
    flagged = [c for c in controls if any(r in new_rules for r in c["confirmed"])]
    return {
        "cases": len(rows),
        "bases": len({r["base"] for r in rows}),
        "per_operator": {op: {"text": coll["operators"][op]["text"], "label": coll["operators"][op]["label"], **dict(v)}
                         for op, v in sorted(per_op.items())},
        "before_alerted": sum(r["before_alerted"] for r in rows),
        "after_detected": sum(r["detected"] for r in rows),
        "control": {"bases": len(controls), "bases_with_confirmed_new_rule_finding": len(flagged)},
    }


SUMMARY_KEYS = ("cases", "bases", "per_operator", "before_alerted", "after_detected", "control", "new_rules", "config")


def attach(rq2: dict, collusion: dict, bench: dict, coll: dict) -> dict:
    """``rq2`` (results/rq2_bench.json) with the collusion summary and the names of all 20 operators; the
    comparison metrics (cases, per_class, macro, per_operator) stay on the 18 operators every tool ran."""
    out = dict(rq2)
    out["operator_names"] = [f"{op} {spec['text']}" for op, spec in {**bench["operators"], **coll["operators"]}.items()]
    out["collusion"] = {k: collusion[k] for k in SUMMARY_KEYS if k in collusion}
    return out
