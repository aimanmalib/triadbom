"""Triad example: one device checked against an SBOM, a CBOM and an AI-BOM in a single scan.

  python -m triadbom.triad seed --image IMAGE -o DIR     write the seeded SBOM and CBOM for IMAGE into DIR
  python -m triadbom.triad summary SCAN.json -o OUT      summarise a scan of the triad device (families, labels, seeds)

The AI-BOM is what the vendor publishes. No SBOM or CBOM is published for the device, so both are *seeded test
documents*: the clean benchmark documents of the image (the same ground truth as the mutation benchmark) with the
errors listed in ``data/triad.json`` injected on purpose. Each document says so in ``metadata.properties``.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any

from triadbom import config
from triadbom.bench import truth
from triadbom.declared.cyclonedx import SEEDED_PROPERTY
from triadbom.evidence import certs, crypto, strings
from triadbom.report_common import AIBOM_KINDS
from triadbom.unpack import unpack

SCHEMA = "triadbom.triad-example/1"
SEEDED_DIR = Path(__file__).resolve().parent.parent / "safeiot" / "1_analysis_object" / "triadbom" / "seeded"  # committed


def clean_documents(image: Path, triad: dict, cfg: dict, catalogue: dict) -> dict[str, dict]:
    """The clean SBOM and CBOM of an ESP32 application image, split from the benchmark ground truth."""
    data = image.read_bytes()
    shown, digest = "/" + image.name, hashlib.sha256(data).hexdigest()
    found = crypto.scan_blob(data, catalogue, shown, digest)
    cert_list, key_list = certs.scan_bytes(data, shown, digest, catalogue["files"])
    runtime = strings.contains_any(data, cfg["ai"]["runtime"]["binary_strings"], shown, digest, cfg["ai"]["runtime"]["name"])
    whole = truth.esp_bom(found, cert_list, key_list, runtime is not None, cfg, catalogue, triad["device"])
    tmp = Path(tempfile.mkdtemp(prefix="triadbom-triad-"))
    try:
        app_desc = unpack(image, tmp).details.get("app_desc") or {}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    binary = {f"{e.subject}.{e.attribute}": e.value for e in strings.binary_patterns(data, cfg["ai"]["esp_strings"], shown, digest)}
    platform = []
    for comp in triad["platform_components"]:
        version = app_desc.get(comp["app_desc"]) if "app_desc" in comp else binary.get(comp["binary"])
        if version:
            platform.append({"type": "library", "bom-ref": f"lib:{comp['name']}", "name": comp["name"],
                             "version": str(version), "purl": comp["purl"].format(version=version)})
    software = [c for c in whole["components"] if c["type"] != "cryptographic-asset"]
    assets = [c for c in whole["components"] if c["type"] == "cryptographic-asset"]
    out = {}
    for bom, components in (("sbom", platform + software), ("cbom", assets)):
        doc = copy.deepcopy(whole)
        doc["components"] = components
        doc["metadata"]["component"]["hashes"] = [{"alg": "SHA-256", "content": digest}]
        out[bom] = doc
    return out


def _index(doc: dict, pred) -> int:
    return next(i for i, c in enumerate(doc["components"]) if pred(c))


def apply_seed(doc: dict, seed: dict, catalogue: dict) -> None:
    op = seed["op"]
    if op == "set_version":
        comp = doc["components"][_index(doc, lambda c: c["name"] == seed["component"])]
        if comp.get("purl") and comp.get("version"):
            comp["purl"] = comp["purl"].replace(f"@{comp['version']}", f"@{seed['value']}")
        comp["version"] = seed["value"]
    elif op == "strip_provenance":
        comp = doc["components"][_index(doc, lambda c: c["name"] == seed["component"])]
        for key in ("purl", "supplier", "hashes"):
            comp.pop(key, None)
    elif op == "remove":
        del doc["components"][_index(doc, lambda c: c["name"] == seed["component"])]
    elif op == "add":
        comp = seed["component"]
        doc["components"].append({"type": "library", "bom-ref": f"lib:{comp['name']}", **comp})
    elif op == "remove_algorithm":
        del doc["components"][_index(doc, lambda c: c.get("bom-ref") == f"crypto:{seed['algorithm']}")]
    elif op == "add_algorithm":
        alg = seed["algorithm"]
        doc["components"].append({"type": "cryptographic-asset", "bom-ref": f"crypto:{alg}",
                                  "name": truth.algorithm_name(alg, catalogue), "cryptoProperties": {"assetType": "algorithm"}})
    else:
        raise ValueError(f"unknown seed operation {op!r}")


def seeded_documents(image: Path, triad: dict | None = None) -> dict[str, dict]:
    triad = triad or config.load("triad")
    catalogue = config.load("algorithms")
    docs = clean_documents(image, triad, config.load("rules"), catalogue)
    for bom, doc in docs.items():
        seeds = [s for s in triad["seeds"] if s["bom"] == bom]
        for seed in seeds:
            apply_seed(doc, seed, catalogue)
        doc["metadata"]["properties"] = [{"name": SEEDED_PROPERTY, "value": "true"}] + [
            {"name": "triadbom:seed", "value": f"{s['id']}: {s['text']} (expected rule {s['expect']})"} for s in seeds]
    return docs


def write_seeded(image: Path, out_dir: Path, triad: dict | None = None) -> list[Path]:
    triad = triad or config.load("triad")
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = []
    for bom, doc in seeded_documents(image, triad).items():
        path = out_dir / triad["files"][bom]
        path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        paths.append(path)
    return paths


def family(rule_id: str) -> str:
    """Rule family: the letters before the number (S, C, A, X, P, DOC)."""
    return re.match(r"[A-Z]+", rule_id).group(0)


def _subject(seed: dict) -> str:
    comp = seed.get("component")
    return comp["name"] if isinstance(comp, dict) else (comp or seed.get("algorithm", ""))


def summarise(scan: dict[str, Any], triad: dict | None = None) -> dict[str, Any]:
    """What the triad run shows: three declared documents, the rule families and labels, and each seed's fate."""
    triad = triad or config.load("triad")
    findings = scan["findings"]
    declared: dict[str, dict[str, Any]] = {}
    for doc in scan["documents"]:
        if doc.get("kind") in AIBOM_KINDS:
            boms, origin = ["aibom"], "vendor-published"
        else:
            boms = [b for b, n in (("sbom", doc.get("components")), ("cbom", doc.get("crypto_assets"))) if n]
            origin = "seeded test document" if doc.get("seeded") else "supplied"
        for bom in boms:
            entry = declared.setdefault(bom, {"files": [], "origin": origin})
            entry["files"].append(doc["file"])
    seeds = []
    for seed in triad["seeds"]:
        subject = _subject(seed)
        hits = [f for f in findings if f["rule_id"] == seed["expect"] and subject in map(str, f["params"].values())]
        seeds.append({"id": seed["id"], "bom": seed["bom"], "expect": seed["expect"], "subject": subject,
                      "detected": bool(hits), "verdicts": sorted({f["verdict"] for f in hits})})
    return {"schema": SCHEMA, "device": triad["device"], "image": scan["image"].get("image"),
            "image_sha256": scan["image"].get("sha256"), "declared": declared,
            "families": sorted({family(f["rule_id"]) for f in findings}),
            "labels": sorted({f["verdict"] for f in findings}),
            "findings": len(findings), "by_verdict": scan["summary"]["by_verdict"],
            "seeds": seeds, "seeds_detected": sum(s["detected"] for s in seeds)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m triadbom.triad", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("seed", help="write the seeded SBOM and CBOM for an image")
    s.add_argument("--image", type=Path, required=True)
    s.add_argument("-o", "--out", type=Path, default=SEEDED_DIR)
    m = sub.add_parser("summary", help="summarise a scan of the triad device")
    m.add_argument("scan", type=Path)
    m.add_argument("-o", "--out", type=Path, required=True)
    args = ap.parse_args(argv)
    if args.cmd == "seed":
        for path in write_seeded(args.image, args.out):
            print(path)
        return 0
    data = summarise(json.loads(args.scan.read_text(encoding="utf-8")))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return 0 if data["seeds_detected"] == len(data["seeds"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
