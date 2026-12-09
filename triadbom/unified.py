"""``triadbom unify``: one evidence-based CycloneDX 1.6 BOM (software, cryptographic assets, AI models) from a scan.

Every component in the unified BOM is something the image itself shows; the ``evidence`` field records where and how
it was found. Declared-but-absent items are not components: they appear as findings in the report instead.
"""

from __future__ import annotations

import json
import sys
import uuid
from datetime import datetime, timezone
from typing import Any

from triadbom import __version__, config, schemas
from triadbom.report_common import NotAScanResult, check_scan, load_scan

SPEC_VERSION = "1.6"


def _prop(name: str, value: Any) -> dict[str, str]:
    prefix = config.load("report")["unified"]["property_prefix"]
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True)
    return {"name": f"{prefix}:{name}", "value": text}


def _sha(value: str | None) -> list[dict[str, str]]:
    return [{"alg": "SHA-256", "content": value}] if value and len(value) == 64 else []


def _occurrence(path: str | None, offset: int | None) -> dict[str, Any]:
    occ: dict[str, Any] = {"location": path or "/"}
    if isinstance(offset, int) and offset >= 0:
        occ["offset"] = offset
    return occ


def _identity(field: str, technique: str, value: str) -> list[dict[str, Any]]:
    return [{"field": field, "confidence": 1.0, "methods": [{"technique": technique, "confidence": 1.0, "value": value}]}]


class _Builder:
    def __init__(self, scan: dict[str, Any]):
        self.scan = scan
        self.cfg = config.load("report")["unified"]
        self.components: list[dict[str, Any]] = []
        self.refs: dict[str, dict[str, Any]] = {}
        self.names: dict[str, str] = {}  # component name -> bom-ref, for attaching findings

    def add(self, ref: str, comp: dict[str, Any]) -> dict[str, Any]:
        if ref in self.refs:
            return self.refs[ref]
        comp = {"bom-ref": ref, **comp}
        comp = {k: v for k, v in comp.items() if v not in (None, [], {})}
        self.components.append(comp)
        self.refs[ref] = comp
        self.names.setdefault(comp["name"], ref)
        return comp

    # -- software -----------------------------------------------------------------------------------------------
    def packages(self, ev: dict[str, Any]) -> None:
        db = ev.get("package_db") or {}
        versions: dict[str, list[dict]] = {}
        for item in ev.get("versions") or []:
            versions.setdefault(item.get("subject"), []).append(item)
        for pkg in ev.get("packages") or []:
            lic = pkg.get("license")
            props = [_prop("origin", pkg["origin"])] if pkg.get("origin") and pkg["origin"] != pkg["name"] else []
            occurrences = [_occurrence(db.get("path"), None)]
            for item in versions.pop(pkg["name"], []):
                props.append(_prop("binary-version", f"{item['value']} ({item['artifact_path']})"))
                occurrences.append(_occurrence(item["artifact_path"], item.get("offset")))
            self.add(f"pkg:{pkg['name']}", {
                "type": self.cfg["package_type"], "name": pkg["name"], "version": pkg.get("version"),
                "licenses": [{"license": {"name": lic}}] if lic and lic != "-" else [],
                "evidence": {"identity": _identity("name", self.cfg["package_db_technique"], db.get("path") or "-"),
                             "occurrences": occurrences},
                "properties": props})
        for subject, items in sorted(versions.items()):  # version strings without an owning package
            item = items[0]
            self.add(f"bin:{subject}", {
                "type": "application", "name": subject, "version": item.get("value"),
                "evidence": {"identity": _identity("version", self.cfg["string_technique"], item["artifact_path"]),
                             "occurrences": [_occurrence(i["artifact_path"], i.get("offset")) for i in items]},
                "properties": [_prop("method", item.get("method"))]})

    def esp(self, ev: dict[str, Any]) -> None:
        image = self.scan["image"]["image"]
        desc = ev.get("app_desc")
        if desc:
            self.add("app:esp", {
                "type": "application", "name": desc.get("project_name") or image, "version": desc.get("version"),
                "evidence": {"occurrences": [_occurrence("/" + image, desc.get("offset"))]},
                "properties": [_prop("idf-version", desc.get("idf_version")), _prop("app-elf-sha256",
                                                                                  desc.get("app_elf_sha256"))]})
        found = list(ev.get("binary_strings") or []) + ([ev["runtime"]] if ev.get("runtime") else [])
        for item in found:
            self.add(f"fw:{item['subject']}", {
                "type": "framework", "name": item["subject"],
                "version": item["value"] if item.get("attribute") == "version" else None,
                "evidence": {"identity": _identity("name", self.cfg["string_technique"], item["artifact_path"]),
                             "occurrences": [_occurrence(item["artifact_path"], item.get("offset"))]},
                "properties": [_prop("method", item.get("method"))]})

    # -- cryptography -------------------------------------------------------------------------------------------
    def crypto(self, ev: dict[str, Any]) -> None:
        catalogue = config.load("algorithms")["algorithms"]
        for lib in ev.get("libraries") or []:
            comp = self.add(f"cryptolib:{lib['subject']}", {
                "type": "library", "name": lib["subject"],
                "evidence": {"identity": _identity("name", self.cfg["elf_technique"], lib["artifact_path"]),
                             "occurrences": []},
                "properties": [_prop("crypto-library", "true")]})
            comp.setdefault("evidence", {}).setdefault("occurrences", []).append(
                _occurrence(lib["artifact_path"], lib.get("offset")))
        primitives = self._primitives()
        for alg, methods in sorted((ev.get("algorithms") or {}).items()):
            primitive = catalogue.get(alg, {}).get("primitive")
            self.add(f"crypto:algorithm:{alg}", {
                "type": "cryptographic-asset", "name": alg,
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {
                    "primitive": primitive if primitive in primitives else self.cfg["crypto_primitive_fallback"]}},
                "evidence": {"occurrences": self._algorithm_occurrences(ev, alg)},
                "properties": [_prop("detected-by", ",".join(methods))]})
        by_file: dict[str, list[dict]] = {}
        for item in ev.get("protocol") or []:
            by_file.setdefault(item["file"], []).append(item)
        for path, items in sorted(by_file.items()):
            self.add(f"crypto:protocol:ssh:{path}", {
                "type": "cryptographic-asset", "name": f"ssh ({path.rsplit('/', 1)[-1]})",
                "cryptoProperties": {"assetType": "protocol", "protocolProperties": {
                    "type": "ssh", "cipherSuites": [{"name": i["name"]} for i in items]}},
                "evidence": {"occurrences": [_occurrence(i["file"], i.get("offset")) for i in items]}})
        for cert in ev.get("certificates") or []:
            self.add(f"crypto:certificate:{cert['fingerprint']}", {
                "type": "cryptographic-asset", "name": cert["subject"] or cert["fingerprint"],
                "hashes": _sha(cert.get("fingerprint")),
                "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
                    "subjectName": cert["subject"], "issuerName": cert["issuer"], "notValidBefore": cert["not_before"],
                    "notValidAfter": cert["not_after"], "certificateFormat": "X.509"}},
                "evidence": {"occurrences": [_occurrence(cert["path"], cert.get("offset"))]},
                "properties": [_prop("key", f"{cert['key_type']}-{cert['key_bits']}"),
                               _prop("signature-hash", cert.get("signature_hash") or "-"),
                               _prop("self-signed", str(bool(cert.get("self_signed"))).lower()),
                               _prop("ca", str(bool(cert.get("is_ca"))).lower())]})
        for key in ev.get("private_keys") or []:
            material = {"type": "private-key"}
            if key.get("key_bits"):
                material["size"] = key["key_bits"]
            self.add(f"crypto:key:{key['path']}@{key.get('offset')}", {
                "type": "cryptographic-asset", "name": f"{key.get('key_type') or key['label']} private key",
                "cryptoProperties": {"assetType": "related-crypto-material",
                                     "relatedCryptoMaterialProperties": material},
                "evidence": {"occurrences": [_occurrence(key["path"], key.get("offset"))]}})

    def _algorithm_occurrences(self, ev: dict[str, Any], alg: str) -> list[dict[str, Any]]:
        """Where an algorithm was seen: the scan's own locations, else the evidence of findings about it.

        The fallback keeps scan results written before ``algorithm_locations`` existed usable; the image root is the
        last resort so that no component is left without a location.
        """
        seen: list[tuple[str, Any]] = []
        for loc in (ev.get("algorithm_locations") or {}).get(alg) or []:
            seen.append((loc.get("file"), loc.get("offset")))
        if not seen:
            for f in self.scan["findings"]:
                for item in f.get("evidence") or []:
                    if item.get("subject") == alg and item.get("kind") in self.cfg["algorithm_evidence_kinds"]:
                        seen.append((item.get("artifact_path"), item.get("offset")))
        unique = list(dict.fromkeys((p, o) for p, o in seen if p))
        return [_occurrence(p, o) for p, o in unique] or [_occurrence(None, None)]

    @staticmethod
    def _primitives() -> set[str]:
        definitions = schemas.cyclonedx_validator().schema["definitions"]
        return set(definitions["cryptoProperties"]["properties"]["algorithmProperties"]["properties"]["primitive"]
                   ["enum"])

    # -- AI models ----------------------------------------------------------------------------------------------
    def models(self, items: list[dict[str, Any]]) -> None:
        for model in items:
            def fmt(t: dict) -> dict[str, str]:
                return {"format": f"{t.get('dtype', '?')}{t.get('shape', '')}".replace(" ", "")}
            self.add(f"model:{model['sha256']}", {
                "type": "machine-learning-model", "name": model.get("declared_as") or f"model-{model['sha256'][:12]}",
                "hashes": _sha(model["sha256"]) if model.get("size_method") == "exact" else [],
                "modelCard": {"modelParameters": {
                    "modelArchitecture": model.get("format"),
                    "inputs": [fmt(t) for t in model.get("inputs") or []],
                    "outputs": [fmt(t) for t in model.get("outputs") or []]}},
                "evidence": {"identity": _identity("hash", self.cfg["model_technique"], model.get("container") or "/"),
                             "occurrences": [_occurrence(model.get("container"), model.get("offset"))]},
                "properties": [_prop("operators", model.get("operators") or []), _prop("size", model.get("size")),
                               _prop("size-method", model.get("size_method")),
                               _prop("tflite-schema-version", model.get("schema_version"))]})

    # -- findings -----------------------------------------------------------------------------------------------
    def _finding_refs(self, f: dict[str, Any]) -> list[str]:
        """Components a finding is about: named software/model, a crypto algorithm, or an SSH name and its server."""
        claim = f.get("claim") or {}
        params = f.get("params") or {}
        refs: list[str] = []
        for name in (params.get("component"), params.get("package"), params.get("model"), claim.get("subject")):
            ref = self.names.get(name) if isinstance(name, str) else None
            if ref:
                refs.append(ref)
                break
        ssh = config.load("algorithms")["ssh_names"]
        algorithm = params.get("algorithm")
        if not isinstance(algorithm, str) and params.get("name") in ssh:
            algorithm = ssh[params["name"]]["algorithm"]
            if isinstance(params.get("file"), str):
                refs.append(f"crypto:protocol:ssh:{params['file']}")
        if isinstance(algorithm, str):
            refs.append(f"crypto:algorithm:{algorithm}")
        return [r for r in dict.fromkeys(refs) if r in self.refs]

    def attach_findings(self) -> None:
        for f in self.scan["findings"]:
            for ref in self._finding_refs(f):
                self.refs[ref].setdefault("properties", []).append(_prop("finding", f"{f['rule_id']}:{f['verdict']}"))


def _timestamp(scan: dict[str, Any], now: datetime | None) -> str:
    stamp = ((scan.get("evidence") or {}).get("crypto") or {}).get("scanned_at")
    if stamp:
        return stamp
    return (now or datetime.now(timezone.utc)).isoformat(timespec="seconds")


def build(scan: dict[str, Any], now: datetime | None = None) -> dict[str, Any]:
    """The unified CycloneDX 1.6 BOM for one scan result."""
    check_scan(scan)
    b = _Builder(scan)
    ev = scan.get("evidence") or {}
    b.packages(ev)
    b.esp(ev)
    b.crypto(ev.get("crypto") or {})
    b.models(ev.get("models") or [])
    b.attach_findings()
    image = scan["image"]
    serial = uuid.uuid5(uuid.UUID(b.cfg["serial_namespace"]), f"{image.get('sha256')}:{__version__}")
    root = {"bom-ref": "image", "type": "firmware", "name": image["image"], "hashes": _sha(image.get("sha256")),
            "properties": [_prop("format", image.get("format")), _prop("verifiable", str(image.get("verifiable")).lower())]}
    if image.get("reason"):
        root["properties"].append(_prop("unverifiable-reason", image["reason"]))
    root = {k: v for k, v in root.items() if v}
    declared = [_prop("declared-document", f"{d.get('kind')}:{d.get('file')}") for d in scan.get("documents") or []]
    return {
        "bomFormat": "CycloneDX", "specVersion": SPEC_VERSION, "serialNumber": f"urn:uuid:{serial}", "version": 1,
        "metadata": {"timestamp": _timestamp(scan, now), "lifecycles": [{"phase": "post-build"}],
                     "tools": {"components": [{"type": "application", "name": "triadbom", "version": __version__}]},
                     "component": root,
                     "properties": declared + [_prop("findings", scan.get("summary", {}).get("by_verdict", {}))]},
        "components": b.components,
        "dependencies": [{"ref": "image", "dependsOn": [c["bom-ref"] for c in b.components]}],
    }


def run(args, msg) -> int:
    """CLI handler for ``triadbom unify``."""
    try:
        bom = build(load_scan(args.input))
    except NotAScanResult as exc:
        print(msg("report.not_scan", detail=str(exc)), file=sys.stderr)
        return 2
    errors = schemas.cyclonedx_errors(bom)
    if errors:
        print(msg("unify.invalid", count=len(errors), first=errors[0]), file=sys.stderr)
        return 1
    text = json.dumps(bom, indent=2) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8")
        print(msg("unify.written", path=args.output, components=len(bom["components"])), file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0
