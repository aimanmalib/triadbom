"""``triadbom scan``: unpack, extract evidence, read the declared documents, run the rules, emit JSON."""

from __future__ import annotations

import json
import sys
import tempfile
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from triadbom import __version__, config, scan_crypto, scan_esp
from triadbom.declared import claims, esphome
from triadbom.declared.esphome import ReleaseDocs
from triadbom.declared.cyclonedx import DeclaredDoc
from triadbom.evidence import bundles, elf, integrity, models, packages, strings
from triadbom.evidence import publisher as publisher_index
from triadbom.evidence.publisher import PublisherIndex
from triadbom.model import UNVERIFIABLE, Evidence, Finding
from triadbom.rules import aibom, compliance, sbom, sbom_db, vulnerable
from triadbom.unpack import FORMAT_ESP32_APP, UnpackResult, unpack
from triadbom.unpack.openwrt import remove_tree

SCHEMA = "triadbom.scan/1"


def _image_summary(result: UnpackResult) -> dict[str, Any]:
    data = result.to_dict()
    data["image"] = Path(result.image).name  # no host paths in results
    data.pop("rootfs", None)
    data["details"] = {k: v for k, v in data["details"].items() if k != "unsquashfs_stderr"}
    return data


def _unverifiable(cfg: dict, result: UnpackResult) -> Finding:
    ev = Evidence("image", Path(result.image).name, "format", result.format, "/", result.offset, result.sha256,
                  "unpack")
    return Finding("U0", cfg["rules"]["U0"]["taxonomy"], UNVERIFIABLE, "finding.U0.unverifiable", [ev],
                   params={"reason": result.reason or result.format})


@dataclass
class RootfsEvidence:
    """Everything read from an unpacked root filesystem; the rules then run against any declared documents."""
    root: Path
    db: packages.PackageDb
    elfs: list
    strings: list[Evidence]
    firmware: list[Evidence]
    crypto: tuple  # scan_crypto.extract_rootfs
    models: list  # parsed TFLite files
    other_models: list[Evidence]  # other model-extension files
    integrity: integrity.Integrity | None = None  # evidence the package database cannot hide (S8-S10)


def extract_rootfs(root: Path, cfg: dict) -> RootfsEvidence:
    elfs = elf.scan(root)
    found_strings = strings.version_strings(root, cfg["version_strings"], cfg["string_max_bytes"])
    found_strings += strings.version_filenames(root, cfg["version_filenames"])
    found_strings += strings.kernel_versions(root)
    parsed, other = models.scan_files(root, cfg["ai"])
    db = packages.read(root)
    return RootfsEvidence(root, db, elfs, found_strings,
                          strings.firmware_blobs(root, cfg["firmware_dirs"]), scan_crypto.extract_rootfs(root, elfs),
                          parsed, other, integrity.read(root, db, cfg["integrity"]))


def evaluate_rootfs(ev: RootfsEvidence, docs: list[DeclaredDoc], cfg: dict, image: Evidence | None = None,
                    now=None, publisher: PublisherIndex | None = None) -> dict[str, Any]:
    """Findings of the package-database (S8-S11), SBOM, CBOM and AI (A1) rules for extracted evidence and a set
    of declared documents. ``publisher`` = the publisher's package index for this release and target (S11)."""
    db = ev.db
    integ = ev.integrity or integrity.read(ev.root, db, cfg["integrity"])
    device = None
    for doc in docs:
        if doc.kind == "profiles" and doc.components:
            device = db.closure([c.name for c in doc.components])
    bundled = {lib.subject for lib in ev.crypto[0].libraries if lib.method == bundles.METHOD}
    inp = sbom.SbomInput(ev.root, db, ev.elfs, ev.strings, ev.firmware, cfg, device, bundled)
    findings = sbom_db.check(cfg, db, integ, publisher) + [f for doc in docs for f in sbom.check(inp, doc)]
    image = image or Evidence("image", ev.root.name, "rootfs", None, "/", None, None, "unpack")
    cbom_body = scan_crypto.evaluate(image, ev.crypto, docs, now)
    findings += cbom_body["findings"]
    ai = aibom.AiInput(image, ev.models, ReleaseDocs(), cfg, config.load("policy"), other_model_files=ev.other_models)
    findings += aibom.undeclared_models(ai)
    evidence = {
        "package_db": {"kind": db.kind, "path": db.path, "sha256": db.sha256, "packages": len(db.packages)},
        "packages": [{"name": p.name, "version": p.version, "origin": p.origin, "license": p.license}
                     for p in sorted(db.packages.values(), key=lambda p: p.name)],
        "elf_files": len(ev.elfs),
        "integrity": integ.summary(),
        "publisher_index": None if publisher is None else dict(publisher.summary(), **{
            k: len(v) for k, v in sbom_db.publisher_comparison(db, publisher).items()}),
        "versions": [e.__dict__ for e in ev.strings],
        "firmware_files": len(ev.firmware),
        "crypto": cbom_body["evidence"],
        "models": [m.to_dict() for m in ev.models] + [e.__dict__ for e in ev.other_models],
    }
    return {"evidence": evidence, "findings": findings}


def analyse_rootfs(root: Path, docs: list[DeclaredDoc], cfg: dict, image: Evidence | None = None,
                   publisher: PublisherIndex | None = None) -> dict[str, Any]:
    """Evidence and findings for an already unpacked root filesystem."""
    return evaluate_rootfs(extract_rootfs(root, cfg), docs, cfg, image, publisher=publisher)


def document_checks(docs: list[DeclaredDoc], cfg: dict, nvd=None) -> tuple[list[Finding], list[dict[str, Any]]]:
    """Rules that read the declared documents alone (P1-P3; S5 when an NVD lookup is given); they run even
    when the image cannot be unpacked."""
    findings, summary = compliance.check(docs, config.load("policy")["minimum_elements"], cfg)
    if nvd is not None:
        findings += vulnerable.check(docs, nvd, cfg)
    return findings, summary


def nvd_lookup(cfg: dict):
    """The online, cached NVD lookup used by ``triadbom scan --nvd``."""
    from triadbom.fetch import PoliteClient, cache_dir
    from triadbom.vuln import NvdLookup
    return NvdLookup(cfg["nvd"], cache_dir() / "nvd", PoliteClient())


def summarise(findings: list[Finding]) -> dict[str, Any]:
    by_rule: dict[str, Counter] = {}
    for f in findings:
        by_rule.setdefault(f.rule_id, Counter())[f.verdict] += 1
    return {"findings": len(findings), "by_verdict": dict(Counter(f.verdict for f in findings)),
            "by_rule": {rule: dict(c) for rule, c in sorted(by_rule.items())}}


def split_documents(paths: list[Path]) -> tuple[list[Path], list[Path]]:
    """(BOM/profiles documents, ESPHome release documents: device YAML, release and model manifests)."""
    boms, release = [], []
    for path in paths:
        if path.suffix.lower() in (".yaml", ".yml"):
            release.append(path)
            continue
        try:
            doc = json.loads(Path(path).read_bytes())
        except (json.JSONDecodeError, UnicodeDecodeError):
            boms.append(path)  # claims.load reports the error
            continue
        (release if esphome.is_release_manifest(doc) or esphome.is_model_manifest(doc) else boms).append(path)
    return boms, release


def scan(image: Path, bom_paths: list[Path], workdir: Path | None = None, elf_path: Path | None = None,
         licenses: dict[str, str] | None = None, nvd=None, index_paths: list[Path] | None = None) -> dict[str, Any]:
    cfg = config.load("rules")
    publisher = publisher_index.load(index_paths) if index_paths else None
    started = time.monotonic()
    tmp = None
    if workdir is None:
        tmp = tempfile.mkdtemp(prefix="triadbom-")
        workdir = Path(tmp)
    try:
        result = unpack(image, workdir)
        bom_only, release_paths = split_documents(list(bom_paths))
        docs = [claims.load(p, result.sha256, Path(image).name) for p in bom_only]
        release = esphome.load(release_paths, licenses)
        if result.verifiable and result.format == FORMAT_ESP32_APP:
            body = scan_esp.analyse(image, result, release, docs, elf_path)
        elif result.verifiable and result.rootfs:
            image_ev = Evidence("image", Path(image).name, "sha256", result.sha256, "/", result.offset, result.sha256,
                                "unpack")
            body = analyse_rootfs(Path(result.rootfs), docs, cfg, image_ev, publisher)
        else:
            body = {"evidence": {}, "findings": [_unverifiable(cfg, result)]}
    finally:
        if tmp is not None:
            remove_tree(Path(tmp))
    findings, compliance_summary = document_checks(docs, cfg, nvd)
    findings = body["findings"] + findings
    return {
        "schema": SCHEMA,
        "tool": {"name": "triadbom", "version": __version__},
        "image": _image_summary(result),
        "documents": [d.summary() for d in docs] + release.summary(),
        "evidence": body["evidence"],
        "compliance": compliance_summary,
        "summary": summarise(findings),
        "findings": [f.to_dict() for f in findings],
        "elapsed_s": round(time.monotonic() - started, 3),
    }


def model_licenses(values: list[str]) -> dict[str, str]:
    """``MANIFEST=SPDX`` pairs (``--model-license``): the licence of the repository that publishes a model manifest."""
    out = {}
    for value in values:
        name, sep, spdx = value.partition("=")
        if not sep or not name.strip() or not spdx.strip():
            raise ValueError(value)
        out[Path(name.strip()).name] = spdx.strip()
    return out


def run(args, msg) -> int:
    """CLI handler for ``triadbom scan``."""
    try:
        licenses = model_licenses(getattr(args, "model_license", None) or [])
    except ValueError as exc:
        print(msg("scan.bad_model_license", value=str(exc)), file=sys.stderr)
        return 2  # same code as cli.EXIT_INPUT
    try:
        nvd = nvd_lookup(config.load("rules")) if getattr(args, "nvd", False) else None
        report = scan(args.image, args.bom, elf_path=getattr(args, "elf", None), licenses=licenses, nvd=nvd,
                      index_paths=getattr(args, "package_index", None) or None)
    except claims.UnsupportedDocument as exc:
        print(msg("scan.unsupported_document", detail=str(exc)), file=sys.stderr)
        return 2  # same code as cli.EXIT_INPUT
    text = json.dumps(report, indent=2, sort_keys=False, default=str) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8")
        print(msg("scan.written", path=args.output, findings=report["summary"]["findings"]), file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0
