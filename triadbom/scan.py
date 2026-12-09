"""``triadbom scan``: unpack, extract evidence, read the declared documents, run the rules, emit JSON."""

from __future__ import annotations

import json
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path
from typing import Any

from triadbom import __version__, config
from triadbom.declared import claims
from triadbom.declared.cyclonedx import DeclaredDoc
from triadbom.evidence import elf, packages, strings
from triadbom.model import UNVERIFIABLE, Evidence, Finding
from triadbom.rules import sbom
from triadbom.unpack import UnpackResult, unpack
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


def analyse_rootfs(root: Path, docs: list[DeclaredDoc], cfg: dict) -> dict[str, Any]:
    """Evidence and findings for an already unpacked root filesystem."""
    db = packages.read(root)
    elfs = elf.scan(root)
    found_strings = strings.version_strings(root, cfg["version_strings"], cfg["string_max_bytes"])
    found_strings += strings.version_filenames(root, cfg["version_filenames"])
    found_strings += strings.kernel_versions(root)
    firmware = strings.firmware_blobs(root, cfg["firmware_dirs"])
    device = None
    for doc in docs:
        if doc.kind == "profiles" and doc.components:
            device = db.closure([c.name for c in doc.components])
    inp = sbom.SbomInput(root, db, elfs, found_strings, firmware, cfg, device)
    findings = [f for doc in docs for f in sbom.check(inp, doc)]
    evidence = {
        "package_db": {"kind": db.kind, "path": db.path, "sha256": db.sha256, "packages": len(db.packages)},
        "packages": [{"name": p.name, "version": p.version, "origin": p.origin, "license": p.license}
                     for p in sorted(db.packages.values(), key=lambda p: p.name)],
        "elf_files": len(elfs),
        "versions": [ev.__dict__ for ev in found_strings],
        "firmware_files": len(firmware),
    }
    return {"evidence": evidence, "findings": findings}


def summarise(findings: list[Finding]) -> dict[str, Any]:
    by_rule: dict[str, Counter] = {}
    for f in findings:
        by_rule.setdefault(f.rule_id, Counter())[f.verdict] += 1
    return {"findings": len(findings), "by_verdict": dict(Counter(f.verdict for f in findings)),
            "by_rule": {rule: dict(c) for rule, c in sorted(by_rule.items())}}


def scan(image: Path, bom_paths: list[Path], workdir: Path | None = None) -> dict[str, Any]:
    cfg = config.load("rules")
    started = time.monotonic()
    tmp = None
    if workdir is None:
        tmp = tempfile.mkdtemp(prefix="triadbom-")
        workdir = Path(tmp)
    try:
        result = unpack(image, workdir)
        docs = [claims.load(p, result.sha256, Path(image).name) for p in bom_paths]
        if result.verifiable and result.rootfs:
            body = analyse_rootfs(Path(result.rootfs), docs, cfg)
        else:
            body = {"evidence": {}, "findings": [_unverifiable(cfg, result)]}
    finally:
        if tmp is not None:
            remove_tree(Path(tmp))
    findings = body["findings"]
    return {
        "schema": SCHEMA,
        "tool": {"name": "triadbom", "version": __version__},
        "image": _image_summary(result),
        "documents": [d.summary() for d in docs],
        "evidence": body["evidence"],
        "summary": summarise(findings),
        "findings": [f.to_dict() for f in findings],
        "elapsed_s": round(time.monotonic() - started, 3),
    }


def run(args, msg) -> int:
    """CLI handler for ``triadbom scan``."""
    try:
        report = scan(args.image, args.bom)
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
