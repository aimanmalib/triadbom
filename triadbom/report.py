"""``triadbom report``: render a scan result as canonical JSON, Markdown, SARIF 2.1.0 or a single-file HTML page."""

from __future__ import annotations

import json
import sys
from typing import Any, Callable

from triadbom import __version__, config, schemas
from triadbom.i18n import Messages
from triadbom.report_common import (NotAScanResult, by_rule, document_rows, layer, layer_matrix, load_scan,
                                    location, message, verdict_counts)

REPORT_SCHEMA = "triadbom.report/1"


def canonical(scan: dict[str, Any], msg: Messages) -> dict[str, Any]:
    """The machine-readable report: the scan plus layer, localised message and counts for every finding."""
    findings = [dict(f, layer=layer(f["rule_id"]), message=message(msg, f)) for f in scan["findings"]]
    return {
        "schema": REPORT_SCHEMA, "tool": scan.get("tool"), "lang": msg.lang, "image": scan.get("image"),
        "documents": scan.get("documents", []),
        "summary": {"verdicts": verdict_counts(scan["findings"]), "layers": layer_matrix(scan["findings"]),
                    "by_rule": scan.get("summary", {}).get("by_rule", {})},
        "compliance": scan.get("compliance", []), "evidence": scan.get("evidence", {}), "findings": findings,
    }


def _md_cell(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def markdown(scan: dict[str, Any], msg: Messages) -> str:
    cfg = config.load("report")
    limit = cfg["rows_per_rule"]["md"]
    image = scan.get("image") or {}
    verdicts = verdict_counts(scan["findings"])
    out = [f"# {msg('report.title')}: {image.get('image', '-')}", "",
           f"- {msg('report.format')}: `{image.get('format', '-')}`",
           f"- SHA-256: `{image.get('sha256') or '-'}`",
           f"- {msg('report.tool')}: triadbom {scan.get('tool', {}).get('version', __version__)}"]
    for row in document_rows(scan):
        seeded = f" ({msg('report.seeded' if row['seeded'] else 'report.supplied')})"
        out.append(f"- {msg('bom.' + row['bom'])}: " + ", ".join(f"`{f}`" for f in row["files"]) + seeded)
    out += ["", f"## {msg('report.summary')}", "",
            "| " + " | ".join([msg("report.layer")] + [msg(f"verdict.{v}") for v in verdicts]) + " |",
            "|" + "---|" * (len(verdicts) + 1)]
    for lay, row in layer_matrix(scan["findings"]).items():
        out.append("| " + " | ".join([msg(f"layer.{lay}")] + [str(row.get(v, 0)) for v in verdicts]) + " |")
    out.append("| **" + msg("report.total") + "** | " + " | ".join(f"**{n}**" for n in verdicts.values()) + " |")
    out += ["", f"> {msg('report.legend')}", ""]
    for v in verdicts:
        out.append(f"- **{msg(f'verdict.{v}')}**: {msg(f'verdict.{v}.help')}")
    for doc in scan.get("compliance") or []:
        out += ["", f"## {msg('report.compliance')}: {doc['file']}", "",
                f"| {msg('report.standard')} | {msg('report.elements_met')} | {msg('report.source')} |", "|---|---|---|"]
        for std, row in doc["standards"].items():
            out.append(f"| {std} ({row['rule']}, {row['status']}) | {row['elements_met']} / {row['elements_checked']} "
                       f"| <{row['source_url']}> |")
    out += ["", f"## {msg('report.findings')}"]
    for rule_id, items in by_rule(scan["findings"]):
        out += ["", f"### {rule_id}: {items[0]['taxonomy']} ({len(items)})", "",
                f"| {msg('report.verdict')} | {msg('report.message')} | {msg('report.evidence')} |", "|---|---|---|"]
        for f in items[:limit]:
            ev = f["evidence"][0]
            out.append(f"| {msg('verdict.' + f['verdict'])} | {_md_cell(message(msg, f))} | `{_md_cell(location(ev))}` "
                       f"({_md_cell(ev.get('method'))}) |")
        if len(items) > limit:
            out.append(f"\n{msg('report.more_rows', count=len(items) - limit)}")
    return "\n".join(out) + "\n"


def sarif(scan: dict[str, Any], msg: Messages) -> dict[str, Any]:
    cfg = config.load("report")
    rules_cfg = config.load("rules")["rules"]
    groups = by_rule(scan["findings"])
    rule_ids = [rule_id for rule_id, _ in groups]
    rules = [{"id": r, "name": r.replace("-", "_"),
              "shortDescription": {"text": rules_cfg.get(r, {}).get("taxonomy", r)},
              "properties": {"layer": layer(r)}} for r in rule_ids]
    results = []
    for rule_id, items in groups:
        for f in items:
            locations = []
            for ev in f["evidence"]:
                path = (ev.get("artifact_path") or "").lstrip("/")
                if not path:
                    continue
                physical: dict[str, Any] = {"artifactLocation": {"uri": path, "uriBaseId": cfg["sarif_uri_base"]}}
                if isinstance(ev.get("offset"), int) and ev["offset"] >= 0:
                    physical["region"] = {"byteOffset": ev["offset"]}
                locations.append({"physicalLocation": physical})
            result = {"ruleId": rule_id, "ruleIndex": rule_ids.index(rule_id), "level": cfg["sarif_level"][f["verdict"]],
                      "message": {"text": message(msg, f)}, "locations": locations,
                      "properties": {"verdict": f["verdict"], "taxonomy": f["taxonomy"], "layer": layer(rule_id)}}
            if f.get("claim"):
                result["properties"]["claim"] = f["claim"]
            results.append(result)
    image = scan.get("image") or {}
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "triadbom", "version": scan.get("tool", {}).get("version", __version__),
                                      "informationUri": cfg["information_uri"], "rules": rules}},
                  "originalUriBaseIds": {cfg["sarif_uri_base"]: {"description": {
                      "text": msg("report.sarif_base", image=image.get("image", "-"))}}},
                  "properties": {"image": image.get("image"), "sha256": image.get("sha256"), "lang": msg.lang},
                  "results": results}],
    }


def _html(scan: dict[str, Any], msg: Messages) -> str:
    from triadbom.report_html import render
    return render(scan, msg)


RENDERERS: dict[str, Callable[[dict[str, Any], Messages], str]] = {
    "json": lambda scan, msg: json.dumps(canonical(scan, msg), indent=2, ensure_ascii=False, default=str) + "\n",
    "md": markdown,
    "sarif": lambda scan, msg: json.dumps(sarif(scan, msg), indent=2, ensure_ascii=False) + "\n",
    "html": _html,
}


def run(args, msg) -> int:
    """CLI handler for ``triadbom report``."""
    try:
        scan = load_scan(args.input)
    except NotAScanResult as exc:
        print(msg("report.not_scan", detail=str(exc)), file=sys.stderr)
        return 2
    if args.format == "sarif":
        errors = schemas.sarif_errors(sarif(scan, msg))
        if errors:
            print(msg("report.sarif_invalid", count=len(errors), first=errors[0]), file=sys.stderr)
            return 1
    text = RENDERERS[args.format](scan, msg)
    if args.output:
        args.output.write_text(text, encoding="utf-8")
        print(msg("report.written", path=args.output, format=args.format), file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0

