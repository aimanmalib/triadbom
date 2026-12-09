"""CycloneDX JSON (1.4 to 1.6) components and dependencies as declared claims."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from triadbom import config
from triadbom.declared import cbom
from triadbom.model import Claim


@dataclass
class DeclaredComponent:
    name: str
    version: str
    pointer: str
    source_file: str
    bom: str = "sbom"
    ref: str = ""
    licenses: list[str] = field(default_factory=list)
    hashes: list[dict] = field(default_factory=list)
    supplier: str = ""
    purl: str = ""
    cpe: str = ""

    def claim(self, attribute: str, value: Any = None) -> Claim:
        pointer = self.pointer if attribute == "present" else f"{self.pointer}/{attribute}"
        return Claim(self.bom, self.name, attribute, self.name if value is None else value,
                     self.source_file, pointer)


@dataclass
class DeclaredDoc:
    kind: str  # cyclonedx | profiles
    source_file: str
    sha256: str
    components: list[DeclaredComponent]
    dependencies: dict[str, list[str]] = field(default_factory=dict)
    details: dict[str, Any] = field(default_factory=dict)
    crypto: list = field(default_factory=list)  # declared/cbom.DeclaredCrypto, CycloneDX documents only
    raw: dict | None = field(default=None, repr=False)  # the parsed CycloneDX JSON (compliance rules P1-P3)

    def by_name(self) -> dict[str, DeclaredComponent]:
        return {c.name: c for c in self.components}

    def summary(self) -> dict[str, Any]:
        return {"kind": self.kind, "file": self.source_file, "sha256": self.sha256,
                "components": len(self.components), "dependency_edges": sum(map(len, self.dependencies.values())),
                **({"crypto_assets": len(self.crypto)} if self.crypto else {}), **self.details}


def is_cyclonedx(doc: Any) -> bool:
    return isinstance(doc, dict) and doc.get("bomFormat") == "CycloneDX"


def _licenses(entry: dict) -> list[str]:
    out = []
    for item in entry.get("licenses", []) or []:
        if "expression" in item:
            out.append(item["expression"])
            continue
        lic = item.get("license", {})
        value = lic.get("id") or lic.get("name")
        if value:
            out.append(value)
    return out


def _supplier(entry: dict) -> str:
    supplier = entry.get("supplier") or {}
    return supplier.get("name", "") if isinstance(supplier, dict) else str(supplier)


def _walk(items: list, pointer: str, source_file: str, out: list[DeclaredComponent]) -> None:
    for i, entry in enumerate(items or []):
        here = f"{pointer}/{i}"
        if entry.get("type") not in (None, "cryptographic-asset", "machine-learning-model", "data"):
            out.append(DeclaredComponent(
                str(entry.get("name", "")), str(entry.get("version", "")), here, source_file,
                ref=str(entry.get("bom-ref", "")), licenses=_licenses(entry), hashes=list(entry.get("hashes", [])),
                supplier=_supplier(entry), purl=str(entry.get("purl", "")), cpe=str(entry.get("cpe", ""))))
        _walk(entry.get("components", []), f"{here}/components", source_file, out)


def parse(doc: dict, source_file: str, sha256: str) -> DeclaredDoc:
    """Software components of a CycloneDX document (crypto and ML assets are read by later layers)."""
    components: list[DeclaredComponent] = []
    _walk(doc.get("components", []), "/components", source_file, components)
    deps = {d.get("ref", ""): list(d.get("dependsOn", []) or []) for d in doc.get("dependencies", []) or []}
    crypto = cbom.parse(doc, source_file, config.load("algorithms")["algorithms"])
    details = {"spec_version": doc.get("specVersion", "")}
    if is_seeded(doc):
        details["seeded"] = True
    return DeclaredDoc("cyclonedx", source_file, sha256, components, deps, details, crypto, raw=doc)


SEEDED_PROPERTY = "triadbom:seeded-test-document"


def is_seeded(doc: dict) -> bool:
    """A test document with errors injected on purpose marks itself with this metadata property."""
    props = (doc.get("metadata") or {}).get("properties") or []
    return any(isinstance(p, dict) and p.get("name") == SEEDED_PROPERTY and str(p.get("value")).lower() == "true"
               for p in props)
