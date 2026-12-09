"""Cross-BOM rules (PRD 5.5): X1 crypto library evidenced by the CBOM layer but absent from every
SBOM; X2 model present but no ML runtime in the SBOM; X3 AI-BOM model hash not embedded.
"""

from __future__ import annotations

import re

from triadbom.declared.cyclonedx import DeclaredDoc
from triadbom.model import CONFIRMED, UNVERIFIABLE, Evidence, Finding
from triadbom.rules.aibom import AiInput, _finding


def crypto_libraries(libraries: list[Evidence], sbom_docs: list[DeclaredDoc], catalogue: dict, cfg: dict) -> list[Finding]:
    """X1: a crypto library the image links (file or linked strings) that no supplied SBOM declares."""
    by_name: dict[str, list[Evidence]] = {}
    for ev in libraries:
        by_name.setdefault(ev.subject, []).append(ev)
    if not by_name:
        return []
    if not sbom_docs:
        evidence = [evs[0] for _, evs in sorted(by_name.items())]
        return [_finding(cfg, "X1", CONFIRMED, "no_sbom", evidence, libraries=", ".join(sorted(by_name)))]
    names = [c.name for doc in sbom_docs for c in doc.components]
    patterns = {lib["name"]: lib["sbom_patterns"] for lib in catalogue["libraries"]}
    out = []
    for lib, evs in sorted(by_name.items()):
        if not any(re.match(p, n) for p in patterns.get(lib, []) for n in names):
            out.append(_finding(cfg, "X1", CONFIRMED, "undeclared", evs, library=lib, files=len(evs),
                                sbom_documents=len(sbom_docs)))
    return out


def runtime_in_sbom(inp: AiInput) -> list[Finding]:
    """X2: the image carries a model and an ML runtime, and no supplied SBOM declares the runtime."""
    if not (inp.embedded or inp.other_model_files) or (inp.runtime is None and inp.kernel_source is None):
        return []
    rt = inp.cfg["ai"]["runtime"]
    names = {n.lower() for n in rt["sbom_names"]}
    if any(c.name.lower() in names for doc in inp.sbom_docs for c in doc.components):
        return []
    evidence = [ev for ev in (inp.runtime, inp.kernel_source) if ev is not None]
    if inp.embedded:
        evidence.insert(0, inp.embedded[0].evidence())
    return [_finding(inp.cfg, "X2", CONFIRMED, "runtime_undeclared", evidence, runtime=rt["name"],
                     sbom_documents=len(inp.sbom_docs), models=len(inp.embedded) + len(inp.other_model_files))]


def model_hashes(inp: AiInput) -> list[Finding]:
    """X3: each declared model whose file hash matches no model embedded in the image."""
    embedded = {e.sha256 for e in inp.embedded}
    out = []
    for model in inp.docs.models:
        doc_ev = Evidence("document", model.model_id, "manifest", model.manifest_file, model.manifest_file, None,
                          model.manifest_sha256, "declared")
        if not model.model_sha256:
            out.append(_finding(inp.cfg, "X3", UNVERIFIABLE, "no_model_file", [doc_ev], model=model.model_id))
        elif model.model_sha256 not in embedded:
            evidence = [e.evidence() for e in inp.embedded if e.sha256 not in {m.model_sha256 for m in inp.docs.models}]
            out.append(_finding(inp.cfg, "X3", CONFIRMED, "hash_mismatch", evidence or [inp.image],
                                model.claim("sha256", model.model_sha256, model.model_file), model=model.model_id,
                                declared=model.model_sha256[:16], embedded=len(inp.embedded)))
    return out


def check(inp: AiInput) -> list[Finding]:
    return runtime_in_sbom(inp) + model_hashes(inp)
