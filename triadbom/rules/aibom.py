"""AI-BOM rules A1-A3 and the documentation rule DOC1 (paper Appendix A).

Inputs are the models found in the image (parsed TFLite flatbuffers, other model files), the
declared model manifests with their model files, the binary's own version strings and, when an
unstripped ELF bound to the image is supplied, the TFLite Micro kernels it registers.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from triadbom.declared.cyclonedx import DeclaredDoc
from triadbom.declared.esphome import DeclaredModel, ReleaseDocs, ota_claims
from triadbom.evidence.models import ModelInfo
from triadbom.model import CONFIRMED, NEEDS_REVIEW, NONE_FOUND, Evidence, Finding


@dataclass
class AiInput:
    image: Evidence  # the scanned artefact itself
    embedded: list[ModelInfo]
    docs: ReleaseDocs
    cfg: dict  # data/rules.json
    policy: dict  # data/policy.json
    binary: dict[str, Evidence] = field(default_factory=dict)  # "<subject>.<attribute>" -> evidence
    kernels: set[str] | None = None  # None = no symbol table available
    kernel_source: Evidence | None = None
    runtime: Evidence | None = None
    other_model_files: list[Evidence] = field(default_factory=list)
    sbom_docs: list[DeclaredDoc] = field(default_factory=list)

    def matched(self) -> dict[str, DeclaredModel]:
        """Embedded model sha256 -> declared model with byte-identical model file."""
        declared = {m.model_sha256: m for m in self.docs.models if m.model_sha256}
        return {e.sha256: declared[e.sha256] for e in self.embedded if e.sha256 in declared}


def _finding(cfg: dict, rule: str, verdict: str, key: str, evidence: list[Evidence], claim=None, **params) -> Finding:
    return Finding(rule, cfg["rules"][rule]["taxonomy"], verdict, f"finding.{rule}.{key}", evidence, claim,
                   params=params)


def version_key(text: str) -> tuple:
    """Order ESPHome-style versions: 2026.11.0b4 < 2026.11.0 < 2026.11.1."""
    m = re.match(r"v?(\d+(?:\.\d+)*)(.*)$", text.strip())
    if not m:
        return ((), 0, text)
    nums = tuple(int(x) for x in m.group(1).split("."))
    nums += (0,) * (3 - len(nums))
    return (nums, 0 if m.group(2) else 1, m.group(2))


def undeclared_models(inp: AiInput) -> list[Finding]:
    """A1: models in the image that no declaration names."""
    matched = inp.matched()
    out = [_finding(inp.cfg, "A1", CONFIRMED, "undeclared", [e.evidence()], model=e.sha256[:16], offset=e.offset,
                    size=e.size, size_method=e.size_method, operators=len(e.operators))
           for e in inp.embedded if e.sha256 not in matched]
    out += [_finding(inp.cfg, "A1", NEEDS_REVIEW, "unparsed_file", [ev], file=ev.artifact_path)
            for ev in inp.other_model_files]
    if not inp.embedded and not inp.other_model_files:
        out.append(_finding(inp.cfg, "A1", NONE_FOUND, "none_found", [inp.image], declared=len(inp.docs.models)))
    return out


def _has(manifest: dict, keys: list[str]) -> bool:
    return any(manifest.get(k) not in (None, "", [], {}) for k in keys)


def missing_metadata(inp: AiInput) -> list[Finding]:
    """A2: required model-card fields (``policy.json``) absent from each declared model's manifest."""
    pol = inp.policy["ai_model_metadata"]
    by_sha = {e.sha256: e for e in inp.embedded}
    out = []
    for model in inp.docs.models:
        missing = [r["field"] for r in pol["required"] if not _has(model.manifest, r["manifest_keys"])]
        ev = [by_sha[model.model_sha256].evidence()] if model.model_sha256 in by_sha else [
            Evidence("document", model.model_id, "manifest", model.manifest_file, model.manifest_file, None,
                     model.manifest_sha256, "declared")]
        if "license" in missing and model.repo_license:
            missing.remove("license")
            out.append(_finding(inp.cfg, "A2", NEEDS_REVIEW, "license_repo_level", ev,
                                model.claim("license", None, "/license"), model=model.model_id,
                                repo_license=model.repo_license))
        if missing:
            out.append(_finding(inp.cfg, "A2", CONFIRMED, "missing", ev, model.claim("model_card", None, "/"),
                                model=model.model_id, fields=", ".join(missing), count=len(missing)))
    return out


def runtime_dependency(inp: AiInput) -> list[Finding]:
    """A3: operators without a kernel in the binary; a model newer than the firmware runtime."""
    out = []
    matched = inp.matched()
    if inp.embedded and inp.kernels is None:
        out.append(_finding(inp.cfg, "A3", NEEDS_REVIEW, "no_symbols", [inp.image], models=len(inp.embedded)))
    elif inp.kernels is not None:
        for e in inp.embedded:
            missing = [op for op in e.operators if op not in inp.kernels]
            if missing:
                name = matched[e.sha256].model_id if e.sha256 in matched else e.sha256[:16]
                verdict = NEEDS_REVIEW if all(op.startswith("CUSTOM:") for op in missing) else CONFIRMED
                out.append(_finding(inp.cfg, "A3", verdict, "missing_kernel", [e.evidence(), inp.kernel_source],
                                    model=name, operators=", ".join(missing)))
    esphome = inp.binary.get("esphome.version")
    if esphome is not None:
        for model in inp.docs.models:
            need = str(model.manifest.get("micro", {}).get("minimum_esphome_version", "") or "")
            if need and version_key(need) > version_key(esphome.value):
                out.append(_finding(inp.cfg, "A3", CONFIRMED, "runtime_too_old", [esphome],
                                    model.claim("minimum_esphome_version", need, "/micro/minimum_esphome_version"),
                                    model=model.model_id, required=need, found=esphome.value))
    return out


def documentation(inp: AiInput) -> list[Finding]:
    """DOC1: release manifest and notes against what the binary reports about itself."""
    if inp.docs.manifest is None:
        return []
    out = []
    project = inp.binary.get("project.version")
    esphome = inp.binary.get("esphome.version")
    for claim in ota_claims(inp.docs.manifest, inp.docs.manifest_file):
        if claim.attribute == "version" and project is not None and claim.value != project.value:
            out.append(_finding(inp.cfg, "DOC1", NEEDS_REVIEW, "version", [project], claim,
                                declared=claim.value, found=project.value))
        elif claim.attribute == "sha256" and claim.subject == inp.image.subject and claim.value != inp.image.sha256:
            out.append(_finding(inp.cfg, "DOC1", CONFIRMED, "hash", [inp.image], claim,
                                declared=claim.value, found=inp.image.sha256))
        elif claim.attribute == "summary" and esphome is not None:
            for spec in inp.cfg["ai"]["notes_patterns"]:
                for m in re.finditer(spec["pattern"], claim.value):
                    if m.group(1) != esphome.value:
                        out.append(_finding(inp.cfg, "DOC1", NEEDS_REVIEW, "notes_version", [esphome], claim,
                                            subject=spec["subject"], declared=m.group(1), found=esphome.value))
    return out


def check(inp: AiInput) -> list[Finding]:
    return undeclared_models(inp) + missing_metadata(inp) + runtime_dependency(inp) + documentation(inp)
