"""Compliance rules P1-P3 (paper Appendix A): minimum elements of NTIA 2021, CISA 2025 and BSI TR-03183-2.

Each declared CycloneDX document is checked against the element lists in ``data/policy.json``
(``minimum_elements``), copied from the official texts. A document-level element is present or not;
a component-level element is reported with the share of components that carry it. The verdict is
CONFIRMED: the document's content is read directly, nothing is inferred.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterator

from triadbom.declared.cyclonedx import DeclaredDoc
from triadbom.model import CONFIRMED, Claim, Evidence, Finding

_SEGMENT = re.compile(r"([^.\[]+)(?:\[([^=\]]+)=([^\]]*)\])?")
EXAMPLES = 5  # component names quoted in a finding


@dataclass
class Component:
    entry: dict
    pointer: str
    nested: bool


def _segments(path: str) -> list[tuple[str, str | None, str | None]]:
    out, pos = [], 0
    while pos < len(path):
        m = _SEGMENT.match(path, pos)
        if not m:
            raise ValueError(f"bad policy path {path!r}")
        out.append((m.group(1), m.group(2), m.group(3)))
        pos = m.end() + 1  # skip the "."
    return out


def _flat(items: list) -> Iterator[Any]:
    for item in items:
        if isinstance(item, list):
            yield from _flat(item)
        else:
            yield item


def values(node: Any, path: str) -> list[Any]:
    """Non-empty values at ``path`` (arrays are walked; ``key[attr=value]`` keeps matching list items)."""
    current = [node]
    for key, attr, want in _segments(path):
        nxt = []
        for item in _flat(current):
            if not isinstance(item, dict) or key not in item:
                continue
            value = item[key]
            if attr is not None:
                value = [v for v in _flat(value if isinstance(value, list) else [value])
                         if isinstance(v, dict) and str(v.get(attr, "")) == want]
            nxt.append(value)
        current = nxt
    return [v for v in _flat(current) if v not in (None, "", {}, [])]


def components(doc: dict, excluded: list[str]) -> list[Component]:
    out: list[Component] = []

    def walk(items: Any, pointer: str, nested: bool) -> None:
        for i, entry in enumerate(items if isinstance(items, list) else []):
            if not isinstance(entry, dict):
                continue
            here = f"{pointer}/{i}"
            if entry.get("type") not in excluded:
                out.append(Component(entry, here, nested))
            walk(entry.get("components"), f"{here}/components", True)

    walk(doc.get("components"), "/components", False)
    return out


def dependency_refs(doc: dict) -> set[str]:
    refs: set[str] = set()
    for dep in doc.get("dependencies") or []:
        if isinstance(dep, dict):
            refs.add(str(dep.get("ref", "")))
            refs.update(str(r) for r in dep.get("dependsOn") or [])
    refs.discard("")
    return refs


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(p) for p in re.findall(r"\d+", str(text))[:3])


def _present(element: dict, node: dict, refs: set[str], comp: Component | None = None) -> bool:
    check = element.get("check")
    if check and check["kind"] == "dependency":
        return comp is not None and (comp.nested or str(comp.entry.get("bom-ref", "")) in refs)
    if check and check["kind"] == "spec_version_min":
        return _version(node.get("specVersion", "")) >= _version(check["value"])
    return any(values(node, path) for path in element["any_of"])


def _doc_evidence(doc: DeclaredDoc) -> Evidence:
    return Evidence("document", doc.source_file, "content", doc.kind, doc.source_file, None, doc.sha256, "declared")


def check_document(doc: DeclaredDoc, policy: dict, cfg: dict) -> tuple[list[Finding], dict[str, Any]]:
    """Findings and a per-standard coverage summary for one declared CycloneDX document."""
    raw = doc.raw or {}
    comps = components(raw, policy["component_types_excluded"])
    refs = dependency_refs(raw)
    findings: list[Finding] = []
    summary: dict[str, Any] = {"file": doc.source_file, "components": len(comps), "standards": {}}
    for std in policy["standards"]:
        rule = std["rule"]
        taxonomy = cfg["rules"][rule]["taxonomy"]
        coverage: dict[str, float] = {}
        for el in std["elements"]:
            base = {"standard": std["id"], "element": el["name"], "document": doc.source_file}
            if el["scope"] == "document":
                ok = _present(el, raw, refs)
                coverage[el["id"]] = 100.0 if ok else 0.0
                if ok:
                    continue
                key, params = "document_missing", base
                if el.get("check", {}).get("kind") == "spec_version_min":
                    key = "spec_version"
                    params = {**base, "found": raw.get("specVersion", ""), "required": el["check"]["value"]}
                claim = Claim("sbom", doc.source_file, el["id"], None, doc.source_file, "/metadata")
                findings.append(Finding(rule, taxonomy, CONFIRMED, f"finding.compliance.{key}", [_doc_evidence(doc)],
                                        claim, params=params))
                continue
            if not comps:
                continue  # nothing to measure; the document summary records zero components
            missing = [c for c in comps if not _present(el, c.entry, refs, c)]
            coverage[el["id"]] = round(100.0 * (len(comps) - len(missing)) / len(comps), 1)
            if missing:
                claim = Claim("sbom", doc.source_file, el["id"], None, doc.source_file, missing[0].pointer)
                findings.append(Finding(
                    rule, taxonomy, CONFIRMED, "finding.compliance.component_missing", [_doc_evidence(doc)], claim,
                    params={**base, "missing": len(missing), "total": len(comps), "coverage_pct": coverage[el["id"]],
                            "examples": [str(c.entry.get("name", c.pointer)) for c in missing[:EXAMPLES]]}))
        summary["standards"][std["id"]] = {
            "rule": rule, "status": std["status"], "source_url": std["source_url"],
            "elements_met": sum(1 for v in coverage.values() if v == 100.0), "elements_checked": len(coverage),
            "coverage_pct": coverage}
    return findings, summary


def check(docs: list[DeclaredDoc], policy: dict, cfg: dict) -> tuple[list[Finding], list[dict[str, Any]]]:
    """P1-P3 over every declared CycloneDX document (OpenWrt ``profiles.json`` is not an SBOM format)."""
    findings: list[Finding] = []
    summaries: list[dict[str, Any]] = []
    for doc in docs:
        if doc.kind != "cyclonedx" or doc.raw is None:
            continue
        f, s = check_document(doc, policy, cfg)
        findings += f
        summaries.append(s)
    return findings, summaries
