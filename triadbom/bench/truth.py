"""Ground truth of the mutation benchmark: a "clean" triad BOM built from one base image's own evidence.

The clean CycloneDX 1.6 document declares exactly what the evidence shows (packages with version, licence and
purl; the dependency edges the ELF files need; every evidenced algorithm; each certificate's key size bound to
its location). A mutation then changes one claim, so every new finding can be traced to that one change.
The clean BOM is derived from the same evidence the rules read: the benchmark measures how well the rules catch
declared-vs-evidence discrepancies, not how complete the evidence extraction is (RQ1 covers that).
"""

from __future__ import annotations

import copy
from typing import Any

from triadbom.declared import cyclonedx
from triadbom.evidence import bundles
from triadbom.declared.cbom import algorithm_id
from triadbom.normalize import match
from triadbom.rules import sbom

SUPPLIER = {"name": "OpenWrt"}


def _doc(base_id: str, components: list[dict], dependencies: list[dict]) -> dict[str, Any]:
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "firmware", "name": base_id, "bom-ref": base_id}},
            "components": components, "dependencies": dependencies}


def package_ref(name: str) -> str:
    return f"pkg:{name}"


def algorithm_name(alg: str, catalogue: dict) -> str | None:
    """An alias of the catalogue entry that maps back to the same id (so the parser reads what we wrote)."""
    for alias in catalogue["algorithms"][alg]["aliases"]:
        if algorithm_id(alias, catalogue["algorithms"]) == alg:
            return alias.upper()
    return None


def crypto_components(found: dict[str, list], cert_list: list, keys: list, catalogue: dict) -> list[dict]:
    """Algorithm assets for every evidenced algorithm (certificate key types included) and one key-material
    asset, with its size and location, for every certificate and private key."""
    algs = set(found) | {catalogue["key_types"][c.key_type] for c in cert_list if c.key_type in catalogue["key_types"]}
    out = []
    for alg in sorted(algs):
        name = algorithm_name(alg, catalogue)
        if name:
            out.append({"type": "cryptographic-asset", "bom-ref": f"crypto:{alg}", "name": name,
                        "cryptoProperties": {"assetType": "algorithm"}})
    material = [(c.path, -1 if c.offset is None else c.offset, c.key_type, c.key_bits, "public-key") for c in cert_list if c.key_bits]
    material += [(k.path, -1 if k.offset is None else k.offset, k.key_type, k.key_bits, "private-key") for k in keys if k.key_bits]
    for path, offset, key_type, bits, kind in sorted(set(material)):
        out.append({"type": "cryptographic-asset", "bom-ref": f"key:{path}@{offset}", "name": f"{key_type}-{bits} {kind}",
                    "cryptoProperties": {"assetType": "related-crypto-material",
                                         "relatedCryptoMaterialProperties": {"type": kind, "size": bits}},
                    "evidence": {"occurrences": [{"location": path, **({"offset": offset} if offset >= 0 else {})}]}})
    return out


def _package_component(pkg) -> dict[str, Any]:
    comp: dict[str, Any] = {"type": "library", "bom-ref": package_ref(pkg.name), "name": pkg.name,
                            "version": pkg.version, "supplier": dict(SUPPLIER),
                            "purl": f"pkg:openwrt/{pkg.name}@{pkg.version}"}
    if pkg.license:
        comp["licenses"] = [{"expression": pkg.license}]
    return comp


def dependency_edges(ev, doc: dict, cfg: dict) -> dict[str, list[str]]:
    """The edges S4 asks for: every ELF NEEDED library owned by another declared package."""
    parsed = cyclonedx.parse(doc, "clean.cdx.json", "")
    inp = sbom.SbomInput(ev.root, ev.db, ev.elfs, ev.strings, ev.firmware, cfg, None)
    edges: dict[str, list[str]] = {}
    for f in sbom.undeclared_dependencies(inp, parsed, match(ev.db, parsed, cfg["normalize"])):
        if f.message_key.endswith("missing_edge"):
            edges.setdefault(package_ref(f.params["component"]), []).append(package_ref(f.params["provider"]))
    return {src: sorted(set(dst)) for src, dst in sorted(edges.items())}


def openwrt_bom(ev, cfg: dict, catalogue: dict, base_id: str) -> dict[str, Any]:
    """Clean triad BOM of an unpacked OpenWrt image (no AI models: the clean AI-BOM is empty)."""
    found, cert_list, keys = ev.crypto
    components = [_package_component(p) for p in sorted(ev.db.packages.values(), key=lambda p: p.name)]
    components += [{"type": "library", "bom-ref": f"lib:{name}", "name": name, "purl": f"pkg:generic/{name}"}
                   for name in sorted({lib.subject for lib in found.libraries if lib.method == bundles.METHOD})]
    doc = _doc(base_id, components, [])
    edges = dependency_edges(ev, doc, cfg)
    doc["dependencies"] = [{"ref": package_ref(p.name), "dependsOn": edges.get(package_ref(p.name), [])}
                           for p in sorted(ev.db.packages.values(), key=lambda p: p.name)]
    doc["components"] += crypto_components(found.by_algorithm(), cert_list, keys, catalogue)
    return doc


def esp_bom(found, cert_list: list, keys: list, runtime: bool, cfg: dict, catalogue: dict, base_id: str) -> dict:
    """Clean SBOM + CBOM of an ESP32 application image: crypto libraries, ML runtime, crypto assets."""
    components = [{"type": "library", "bom-ref": f"lib:{name}", "name": name, "purl": f"pkg:generic/{name}"}
                  for name in found.library_names()]
    if runtime:
        name = cfg["ai"]["runtime"]["name"]
        components.append({"type": "library", "bom-ref": f"lib:{name}", "name": name, "purl": f"pkg:generic/{name}"})
    doc = _doc(base_id, components, [])
    doc["components"] += crypto_components(found.by_algorithm(), cert_list, keys, catalogue)
    return doc


def clone(doc: dict) -> dict:
    return copy.deepcopy(doc)


def complete_release(release, policy: dict, fill: str):
    """The clean AI-BOM: the published release documents with every required model-card field present
    (missing ones filled with a marker value), so that the control carries no A2 finding of its own."""
    docs = copy.deepcopy(release)
    for model in docs.models:
        for req in policy["ai_model_metadata"]["required"]:
            if not any(model.manifest.get(k) not in (None, "", [], {}) for k in req["manifest_keys"]):
                model.manifest[req["manifest_keys"][0]] = fill
    return docs
