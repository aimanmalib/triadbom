"""Shared helpers for ``triadbom unify`` and ``triadbom report``: load a scan result, render messages, group findings."""

from __future__ import annotations

import json
import string
from collections import Counter
from pathlib import Path
from typing import Any

from triadbom import config
from triadbom.i18n import Messages

SCAN_SCHEMA = "triadbom.scan/1"


class NotAScanResult(ValueError):
    """The input is not the full JSON written by ``triadbom scan``."""


def load_scan(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NotAScanResult(f"{Path(path).name}: {exc}") from exc
    check_scan(data, Path(path).name)
    return data


def check_scan(data: Any, name: str = "input") -> None:
    if not isinstance(data, dict) or data.get("schema") != SCAN_SCHEMA:
        raise NotAScanResult(f"{name}: schema is not {SCAN_SCHEMA}")
    if not isinstance(data.get("findings"), list):
        raise NotAScanResult(f"{name}: 'findings' is not a list (compact corpus records cannot be reported)")


def _text(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        return ", ".join(_text(v) for v in value)
    if value is None:
        return "-"
    return str(value)


class _Params(dict):
    def __missing__(self, key: str) -> str:
        return "?"


def message(msg: Messages, finding: dict[str, Any]) -> str:
    """The localised sentence of a finding; a missing parameter shows as '?' rather than failing the report."""
    key = finding.get("message_key", "")
    try:
        template = msg.template(key)
    except KeyError:
        return key
    params = _Params({k: _text(v) for k, v in (finding.get("params") or {}).items()})
    return string.Formatter().vformat(template, (), params)


def layer(rule_id: str, cfg: dict[str, Any] | None = None) -> str:
    report_cfg = config.load("report")
    if rule_id in report_cfg["rule_layer"]:
        return report_cfg["rule_layer"][rule_id]
    rules = (cfg or config.load("rules"))["rules"]
    return rules.get(rule_id, {}).get("bom", "sbom")


def rule_sort_key(rule_id: str) -> tuple[int, str]:
    order = config.load("report")["layer_order"]
    lay = layer(rule_id)
    return (order.index(lay) if lay in order else len(order), rule_id)


def by_rule(findings: list[dict[str, Any]]) -> list[tuple[str, list[dict[str, Any]]]]:
    """Findings grouped by rule, in layer order, each group sorted by verdict order."""
    verdicts = config.load("report")["verdict_order"]
    groups: dict[str, list[dict[str, Any]]] = {}
    for f in findings:
        groups.setdefault(f["rule_id"], []).append(f)
    out = []
    for rule_id in sorted(groups, key=rule_sort_key):
        items = sorted(groups[rule_id], key=lambda f: verdicts.index(f["verdict"]) if f["verdict"] in verdicts else 99)
        out.append((rule_id, items))
    return out


def layer_matrix(findings: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    """{layer: {verdict: count}} over every configured layer (zero rows included)."""
    cfg = config.load("report")
    matrix = {lay: {v: 0 for v in cfg["verdict_order"]} for lay in cfg["layer_order"]}
    for f in findings:
        row = matrix.setdefault(layer(f["rule_id"]), {v: 0 for v in cfg["verdict_order"]})
        row[f["verdict"]] = row.get(f["verdict"], 0) + 1
    return matrix


def verdict_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = Counter(f["verdict"] for f in findings)
    return {v: counts.get(v, 0) for v in config.load("report")["verdict_order"]}


def location(ev: dict[str, Any]) -> str:
    path = ev.get("artifact_path") or "-"
    return f"{path} @ {ev['offset']}" if ev.get("offset") is not None else path


def short_hash(value: str | None) -> str:
    if not value:
        return "-"
    n = config.load("report")["hash_display_chars"]
    return value if len(value) <= n else value[:n] + "…"


AIBOM_KINDS = ("release-manifest", "device-yaml", "model-manifest")


def document_rows(scan: dict[str, Any]) -> list[dict[str, Any]]:
    """Declared documents grouped by the BOM type they claim (sbom, cbom, aibom) and origin (seeded or supplied)."""
    groups: dict[tuple[str, bool], list[str]] = {}
    for doc in scan.get("documents") or []:
        if doc.get("kind") in AIBOM_KINDS:
            boms = ["aibom"]
        else:
            boms = (["sbom"] if doc.get("components") or doc.get("kind") == "profiles" else []) + \
                   (["cbom"] if doc.get("crypto_assets") else [])
        for bom in boms or ["sbom"]:
            groups.setdefault((bom, bool(doc.get("seeded"))), []).append(doc.get("file", "-"))
    order = {"sbom": 0, "cbom": 1, "aibom": 2}
    return [{"bom": bom, "seeded": seeded, "files": files}
            for (bom, seeded), files in sorted(groups.items(), key=lambda kv: (order[kv[0][0]], kv[0][1]))]
