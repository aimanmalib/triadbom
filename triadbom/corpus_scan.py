"""Corpus run for the SBOM layer (RQ1): fetch each OpenWrt image once, scan it against the target SBOM and
its ``profiles.json`` entry, keep a compact evidence record and aggregate the records into one result.

The compact record keeps every finding (rule, verdict, message key and parameters) but drops the per-finding
evidence objects and the full package list, so one record stays small enough to track in git.
"""

from __future__ import annotations

import dataclasses
import json
import statistics
import time
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Iterable

from triadbom import __version__, config
from triadbom import corpus_openwrt as co
from triadbom.declared import claims
from triadbom.fetch import FetchError
from triadbom.model import CONFIRMED, Finding
from triadbom.scan import _image_summary, _unverifiable, evaluate_rootfs, extract_rootfs, summarise

SCHEMA = "triadbom.corpus-evidence/2"
RESULT_SCHEMA = "triadbom.rq1-sbom/1"


def evidence_path(root: Path, target: dict) -> Path:
    return root / "openwrt" / target["release"] / target["subtarget"].replace("/", "-") / f"{target['profile']}.json"


def cached_document(client, url: str, path: Path) -> Path | None:
    """Fetch a declared document once; None when the publisher does not provide it."""
    if not path.exists():
        try:
            raw = client.get_bytes(url)
        except (OSError, FetchError):
            return None
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    return path


def compact_findings(findings: Iterable[Finding]) -> dict[str, dict[str, Any]]:
    """Group findings by ``rule/verdict/key``; parameters become rows under a shared field list."""
    groups: dict[str, list[Finding]] = {}
    for f in findings:
        key = f"{f.rule_id}/{f.verdict}/{f.message_key.rsplit('.', 1)[-1]}"
        groups.setdefault(key, []).append(f)
    out: dict[str, dict[str, Any]] = {}
    for key in sorted(groups):
        fields = sorted({p for f in groups[key] for p in f.params})
        rows = sorted(([f.params.get(p, "") for p in fields] for f in groups[key]), key=json.dumps)
        out[key] = {"fields": fields, "rows": rows}
    return out


def rows_of(record: dict, rule: str, verdict: str | None = None, key: str | None = None) -> list[dict]:
    """Findings of a compact record as dicts, filtered by rule and optionally verdict and key."""
    out = []
    for gkey, group in record.get("findings", {}).items():
        g_rule, g_verdict, g_key = gkey.split("/")
        if g_rule != rule or (verdict and g_verdict != verdict) or (key and g_key != key):
            continue
        out += [dict(zip(group["fields"], row)) for row in group["rows"]]
    return out


class _TimedClient:
    """Wraps a client so the download time is measured apart from the analysis."""

    def __init__(self, client, clock: Callable[[], float]):
        self._client, self._clock, self.download_s = client, clock, 0.0

    def download(self, url: str, dest: Path, sha256: str) -> Path:
        start = self._clock()
        try:
            return self._client.download(url, dest, sha256)
        finally:
            self.download_s = self._clock() - start


def _crypto_summary(crypto: dict) -> dict[str, Any]:
    """Counts of the CBOM evidence of one image (lists become their length)."""
    out: dict[str, Any] = {}
    for k, v in sorted((crypto or {}).items()):
        if isinstance(v, (list, dict)):
            out[k] = len(v)
        elif isinstance(v, (int, float)) and not isinstance(v, bool):
            out[k] = v
    return out


def one_bom_change(docs: list) -> list:
    """The declared documents with one component removed from the first non-empty document (RQ4 re-run cost)."""
    out, changed = [], False
    for doc in docs:
        if not changed and doc.components:
            doc, changed = dataclasses.replace(doc, components=doc.components[1:]), True
        out.append(doc)
    return out


def scan_target(target: dict, client, cfg: dict, work: Path, meta: Path,
                clock: Callable[[], float] = time.monotonic,
                validator: Callable[[dict, Path], dict] | None = None) -> dict[str, Any]:
    """Download, unpack, scan and delete one corpus image; returns its compact evidence record.

    ``timing_s.analyse`` = evidence extraction + rule evaluation; ``timing_s.reevaluate`` = rule evaluation
    again after one declared component is removed, on the already extracted evidence (the CI re-run cost).
    ``validator(findings, root)`` re-checks findings with a second tool while the root is unpacked.
    """
    rules_cfg = config.load("rules")
    sub = target["subtarget"].replace("/", "-")
    paths = [cached_document(client, target["bom_url"], meta / target["release"] / f"{sub}.bom.cdx.json"),
             cached_document(client, target["profiles_url"], meta / target["release"] / f"{sub}.profiles.json")]
    missing = [name for name, p in zip(("bom", "profiles"), paths) if p is None]
    timed = _TimedClient(client, clock)
    record: dict[str, Any] = {}
    start = clock()

    def on_rootfs(t: dict, result) -> None:
        mark = clock()
        docs = [claims.load(p, result.sha256, t["image"]) for p in paths if p is not None]
        reeval_s = None
        if result.verifiable and result.rootfs:
            extracted = extract_rootfs(Path(result.rootfs), rules_cfg)
            extract_s = clock() - mark
            body = evaluate_rootfs(extracted, docs, rules_cfg)
            evaluate_s = clock() - mark - extract_s
            again = clock()
            evaluate_rootfs(extracted, one_bom_change(docs), rules_cfg)
            reeval_s = clock() - again
        else:
            body = {"evidence": {}, "findings": [_unverifiable(rules_cfg, result)]}
            extract_s, evaluate_s = clock() - mark, 0.0
        ev = body["evidence"]
        findings = compact_findings(body["findings"])
        record.update({
            "image": _image_summary(result),
            "documents": [d.summary() for d in docs],
            "missing_documents": missing,
            "evidence": {"package_db": ev.get("package_db"), "elf_files": ev.get("elf_files", 0),
                         "version_strings": len(ev.get("versions", [])),
                         "firmware_files": ev.get("firmware_files", 0),
                         "crypto": _crypto_summary(ev.get("crypto")), "models": len(ev.get("models", []))},
            "summary": summarise(body["findings"]),
            "findings": findings,
            "_times": (extract_s, evaluate_s, reeval_s, mark - start),
        })
        if validator is not None and result.verifiable and result.rootfs:
            v_start = clock()
            record["validation"] = validator(findings, Path(result.rootfs))
            record["_validate_s"] = clock() - v_start

    co.process(target, timed, cfg, work, on_rootfs=on_rootfs)
    extract_s, evaluate_s, reeval_s, ready_s = record.pop("_times")
    total = clock() - start - (reeval_s or 0.0) - record.pop("_validate_s", 0.0)  # measurement work is not scan time
    timing = {"download": round(timed.download_s, 3), "unpack": round(ready_s - timed.download_s, 3),
              "extract": round(extract_s, 3), "evaluate": round(evaluate_s, 3),
              "analyse": round(extract_s + evaluate_s, 3), "total": round(total, 3)}
    if reeval_s is not None:
        timing["reevaluate"] = round(reeval_s, 3)
    return {
        "schema": SCHEMA,
        "tool": {"name": "triadbom", "version": __version__},
        "target": {k: target[k] for k in ("release", "subtarget", "profile", "image", "image_type", "sha256", "size")},
        **record,
        "timing_s": timing,
    }


def is_current(path: Path, target: dict) -> bool:
    """A stored record for the same image and tool version can be reused (resumable corpus runs)."""
    if not path.exists():
        return False
    try:
        old = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return False
    return (old.get("schema") == SCHEMA and old.get("target", {}).get("sha256") == target["sha256"]
            and old.get("tool", {}).get("version") == __version__)


def write_record(path: Path, record: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")


def load_records(root: Path) -> list[dict]:
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(root.rglob("*.json"))]


def _dist(values: list[float]) -> dict[str, float]:
    if not values:
        return {"n": 0}
    ordered = sorted(values)
    p95 = ordered[min(len(ordered) - 1, max(0, int(round(0.95 * len(ordered))) - 1))]
    return {"n": len(ordered), "min": ordered[0], "median": statistics.median(ordered), "p95": p95,
            "max": ordered[-1], "sum": round(sum(ordered), 3)}


def image_metrics(record: dict) -> dict[str, int]:
    """Per-image counts used by the RQ1 tables."""
    undeclared = rows_of(record, "S1", CONFIRMED, "undeclared")
    return {
        "packages": (record.get("evidence", {}).get("package_db") or {}).get("packages", 0),
        "s1_undeclared": len(undeclared),
        "s1_undeclared_accuracy": sum(r.get("gap") == "accuracy" for r in undeclared),
        "s1_undeclared_granularity": sum(r.get("gap") == "granularity" for r in undeclared),
        "s1_abi_name": len(rows_of(record, "S1", key="abi_name")),
        "s3a_release_only": len(rows_of(record, "S3a")),
        "s3b_version": len(rows_of(record, "S3b")),
        "s4_missing_edge": len(rows_of(record, "S4")),
        "s6": len(rows_of(record, "S6")),
        "s7_unbound": len(rows_of(record, "S7")),
    }


def aggregate(records: list[dict]) -> dict[str, Any]:
    """RQ1 SBOM summary over compact records (one per image); every number here is counted, not typed."""
    by_rule: dict[str, Counter] = {}
    per_sub: dict[str, dict[str, Any]] = {}
    metrics: dict[str, list[int]] = {}
    timing: dict[str, list[float]] = {}
    releases: Counter = Counter()
    unverifiable = 0
    for rec in records:
        t = rec["target"]
        releases[t["release"]] += 1
        sub = per_sub.setdefault(f"{t['release']} {t['subtarget']}", {"images": 0, "verifiable": 0, "db": Counter()})
        sub["images"] += 1
        if rec.get("image", {}).get("verifiable"):
            sub["verifiable"] += 1
        else:
            unverifiable += 1
        sub["db"][(rec.get("evidence", {}).get("package_db") or {}).get("kind") or "none"] += 1
        for rule, verdicts in rec["summary"]["by_rule"].items():
            by_rule.setdefault(rule, Counter()).update(verdicts)
        for name, value in image_metrics(rec).items():
            metrics.setdefault(name, []).append(value)
        for name, value in rec.get("timing_s", {}).items():
            timing.setdefault(name, []).append(value)
    with_accuracy_gap = sum(v > 0 for v in metrics.get("s1_undeclared_accuracy", []))
    return {
        "schema": RESULT_SCHEMA,
        "tool": {"name": "triadbom", "version": __version__},
        "images": len(records),
        "subtargets": len({r["target"]["subtarget"] for r in records}),
        "releases": dict(sorted(releases.items())),
        "unverifiable_images": unverifiable,
        "images_with_undeclared_accuracy_gap": with_accuracy_gap,
        "images_with_any_s1": sum(v > 0 for v in metrics.get("s1_undeclared", [])),
        "findings_by_rule": {rule: dict(sorted(c.items())) for rule, c in sorted(by_rule.items())},
        "per_image": {name: _dist(vals) for name, vals in sorted(metrics.items())},
        "per_subtarget": {k: {"images": v["images"], "verifiable": v["verifiable"], "package_db": dict(v["db"])}
                          for k, v in sorted(per_sub.items())},
        "timing_s": {name: _dist(vals) for name, vals in sorted(timing.items())},
    }
