"""SBOM rules for a single-file ESP32 application image (no package database).

A monolithic image cannot be listed like a root filesystem, so each declared software component is checked
against whatever the image itself records about it:

* S3b: a declared version against a version field the image carries (``esp_app_desc_t`` is a structured
  header, CONFIRMED; a version string found by pattern is NEEDS-REVIEW);
* S2: a component with a known signature (crypto library strings, ML runtime strings) whose signature is not in
  the image (NEEDS-REVIEW: code can be renamed); a component with neither a signature nor a version field is
  UNVERIFIABLE, because nothing in the image can confirm or refute it;
* S7: provenance fields, exactly as for any other SBOM.

Which components have a version field or a signature is configuration (``data/rules.json`` ``esp_sbom`` and the
library catalogue in ``data/algorithms.json``), not code.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from triadbom.declared.cyclonedx import DeclaredComponent, DeclaredDoc
from triadbom.model import CONFIRMED, NEEDS_REVIEW, UNVERIFIABLE, Evidence, Finding
from triadbom.rules import sbom


@dataclass
class EspSbomInput:
    image: Evidence  # the scanned image itself
    app_desc: dict | None  # parsed esp_app_desc_t, None when absent
    binary: dict[str, Evidence]  # "<subject>.<attribute>" -> version string evidence
    signatures: dict[str, list[str]]  # signature name -> regexes over SBOM component names
    hits: dict[str, Evidence]  # signature name -> evidence that the signature is in the image
    cfg: dict  # data/rules.json
    sources: list[dict] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.sources = self.cfg["esp_sbom"]["versions"]


def _finding(cfg: dict, rule: str, verdict: str, key: str, evidence: list[Evidence], claim=None, **params) -> Finding:
    return Finding(rule, cfg["rules"][rule]["taxonomy"], verdict, f"finding.{rule}.{key}", evidence, claim,
                   params=params)


def _matches(name: str, patterns: list[str]) -> bool:
    return any(re.match(p, name.lower()) for p in patterns)


def _version_source(inp: EspSbomInput, comp: DeclaredComponent) -> tuple[Evidence, str] | None:
    """Evidence of the version the image records for ``comp`` and the verdict a mismatch earns."""
    for src in inp.sources:
        if not _matches(comp.name, src["names"]):
            continue
        if src["source"] == "app_desc" and inp.app_desc and inp.app_desc.get(src["field"]):
            value = str(inp.app_desc[src["field"]])
            return (Evidence("image", comp.name, "version", value, inp.image.artifact_path, inp.app_desc.get("offset"),
                             inp.image.sha256, "esp_app_desc_t"), CONFIRMED)
        if src["source"] == "string" and f"{src['subject']}.version" in inp.binary:
            return inp.binary[f"{src['subject']}.version"], NEEDS_REVIEW
    return None


def _strip(version: str, prefixes: list[str]) -> str:
    for p in prefixes:
        if version.startswith(p):
            return version[len(p):]
    return version


def versions(inp: EspSbomInput, doc: DeclaredDoc) -> tuple[list[Finding], set[str]]:
    """S3b for every declared component with a version source; also returns the names that had one."""
    out, checked = [], set()
    prefixes = inp.cfg["esp_sbom"]["version_prefixes"]
    for comp in doc.components:
        found = _version_source(inp, comp)
        if found is None:
            continue
        checked.add(comp.name)
        ev, verdict = found
        if comp.version and _strip(comp.version, prefixes) != _strip(str(ev.value), prefixes):
            key = "esp_version" if verdict == CONFIRMED else "string_version"
            out.append(_finding(inp.cfg, "S3b", verdict, key, [ev], comp.claim("version", comp.version),
                                component=comp.name, declared=comp.version, found=ev.value, document=doc.source_file))
    return out, checked


def presence(inp: EspSbomInput, doc: DeclaredDoc, checked: set[str]) -> list[Finding]:
    """S2 for declared components the image cannot vouch for."""
    out = []
    for comp in doc.components:
        if comp.name in checked:
            continue
        sig = next((s for s, pats in sorted(inp.signatures.items()) if _matches(comp.name, pats)), None)
        if sig is not None and sig in inp.hits:
            continue
        search = Evidence("image", comp.name, "signature", sig, inp.image.artifact_path, None, inp.image.sha256,
                          "binary-string" if sig else "none")
        if sig is not None:
            out.append(_finding(inp.cfg, "S2", NEEDS_REVIEW, "esp_no_signature", [search], comp.claim("present"),
                                component=comp.name, signature=sig, document=doc.source_file))
        else:
            out.append(_finding(inp.cfg, "S2", UNVERIFIABLE, "esp_unverifiable", [search], comp.claim("present"),
                                component=comp.name, document=doc.source_file))
    return out


def check(inp: EspSbomInput, docs: list[DeclaredDoc]) -> list[Finding]:
    out: list[Finding] = []
    for doc in docs:
        if doc.kind != "cyclonedx" or not doc.components:
            continue
        found, checked = versions(inp, doc)
        out += found + presence(inp, doc, checked)
        out += sbom.unbound_provenance(inp, doc)  # reads inp.cfg only
    return out
