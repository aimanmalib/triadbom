"""Evidence and AI-BOM findings for an ESP32 application image (ESPHome ``.ota.bin``).

An unstripped ELF is used for kernel symbols only when its SHA-256 equals the ``app_elf_sha256``
recorded in the image's ``esp_app_desc_t`` (the build binds the two); otherwise it is ignored.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from triadbom import config, scan_crypto
from triadbom.declared.cyclonedx import DeclaredDoc
from triadbom.declared.esphome import ReleaseDocs
from triadbom.evidence import elf as elf_ev
from triadbom.evidence import models, strings
from triadbom.model import Evidence
from triadbom.rules import aibom, cross, sbom_esp
from triadbom.unpack import UnpackResult


def _bound_elf(elf_path: Path | None, app_desc: dict | None, cfg: dict) -> tuple[dict[str, Any], set | None, Evidence | None]:
    if elf_path is None:
        return {"supplied": False}, None, None
    digest = hashlib.sha256(Path(elf_path).read_bytes()).hexdigest()
    expected = (app_desc or {}).get("app_elf_sha256", "")
    info: dict[str, Any] = {"supplied": True, "file": Path(elf_path).name, "sha256": digest, "bound": digest == expected}
    if not info["bound"]:
        return info, None, None
    found = elf_ev.symbol_names(Path(elf_path), cfg["ai"]["runtime"]["kernel_symbol"])
    if found is None:
        info["symbols"] = 0
        return info, None, None
    kernels, total = found
    info.update(symbols=total, kernels=sorted(kernels))
    ev = Evidence("elf", cfg["ai"]["runtime"]["name"], "kernels", len(kernels), "/" + Path(elf_path).name, None,
                  digest, "elf-symtab")
    return info, kernels, ev


def _sbom_input(image_ev: Evidence, app_desc: dict | None, found: list[Evidence], runtime: Evidence | None,
                kernel_ev: Evidence | None, cbom_body: dict, cfg: dict) -> sbom_esp.EspSbomInput:
    """Signatures (crypto libraries + ML runtime) and their hits in this image, for the SBOM presence check."""
    rt = cfg["ai"]["runtime"]
    signatures = {lib["name"]: lib["sbom_patterns"] for lib in config.load("algorithms")["libraries"]}
    signatures[rt["name"]] = ["^" + re.escape(n.lower()) + "$" for n in rt["sbom_names"]]
    hits = {ev["subject"]: Evidence(**ev) for ev in cbom_body["evidence"].get("libraries", [])}
    if runtime is not None or kernel_ev is not None:
        hits[rt["name"]] = runtime or kernel_ev
    return sbom_esp.EspSbomInput(image_ev, app_desc, {f"{e.subject}.{e.attribute}": e for e in found}, signatures,
                                 hits, cfg)


def analyse(image: Path, result: UnpackResult, docs: ReleaseDocs, sbom_docs: list[DeclaredDoc],
            elf_path: Path | None = None) -> dict[str, Any]:
    cfg, policy = config.load("rules"), config.load("policy")
    data = Path(image).read_bytes()
    shown = "/" + Path(image).name
    image_ev = Evidence("image", Path(image).name, "sha256", result.sha256, shown, 0, result.sha256, "unpack")
    known = {m.model_sha256: m.model_bytes for m in docs.models if m.model_bytes}
    embedded = models.embedded_tflite(data, cfg["ai"], shown, known)
    found = strings.binary_patterns(data, cfg["ai"]["esp_strings"], shown, result.sha256)
    runtime = strings.contains_any(data, cfg["ai"]["runtime"]["binary_strings"], shown, result.sha256,
                                   cfg["ai"]["runtime"]["name"])
    app_desc = result.details.get("app_desc")
    elf_info, kernels, kernel_ev = _bound_elf(elf_path, app_desc, cfg)
    inp = aibom.AiInput(image_ev, embedded, docs, cfg, policy, {f"{e.subject}.{e.attribute}": e for e in found},
                        kernels, kernel_ev, runtime, [], sbom_docs)
    findings = aibom.check(inp) + cross.check(inp)
    cbom_body = scan_crypto.analyse_blob(data, sbom_docs, image_ev)
    findings += cbom_body["findings"]
    findings += sbom_esp.check(_sbom_input(image_ev, app_desc, found, runtime, kernel_ev, cbom_body, cfg), sbom_docs)
    matched = inp.matched()
    evidence = {
        "app_desc": app_desc,
        "binary_strings": [e.__dict__ for e in found],
        "runtime": runtime.__dict__ if runtime else None,
        "elf": elf_info,
        "models": [dict(m.to_dict(), declared_as=matched[m.sha256].model_id if m.sha256 in matched else None)
                   for m in embedded],
        "crypto": cbom_body["evidence"],
    }
    return {"evidence": evidence, "findings": findings}
