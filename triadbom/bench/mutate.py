"""Mutation operators of the benchmark (paper Appendix B): M1-M14 change a declared document, E1-E4 add an artefact
to a copy of the image. Each case carries its label (rule, subject); the choice of subjects is seeded.
"""

from __future__ import annotations

import copy
import hashlib
import random
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable

from triadbom.bench import synth, truth
from triadbom.declared.esphome import ReleaseDocs


@dataclass
class Case:
    base: str
    op: str
    k: int
    label: tuple[str, str]
    bom: dict | None = None  # M1-M10: the mutated CycloneDX document
    release: ReleaseDocs | None = None  # M11-M14: the mutated AI-BOM (ESPHome release documents)
    inject: tuple[str, bytes] | None = None  # E1-E4: (path inside the image, bytes)
    note: dict[str, Any] = field(default_factory=dict)


def rng_for(seed: int, base: str, op: str) -> random.Random:
    return random.Random(f"{seed}|{base}|{op}")


def _pick(rng: random.Random, items: list, n: int) -> list:
    return rng.sample(items, min(n, len(items)))


def _components(doc: dict, pred: Callable[[dict], bool]) -> list[int]:
    return [i for i, c in enumerate(doc["components"]) if pred(c)]


def _is_package(c: dict) -> bool:
    return c.get("type") == "library" and str(c.get("bom-ref", "")).startswith("pkg:")


def _is_algorithm(c: dict) -> bool:
    return c.get("type") == "cryptographic-asset" and c["cryptoProperties"].get("assetType") == "algorithm"


def _is_material(c: dict) -> bool:
    return (c.get("type") == "cryptographic-asset"
            and c["cryptoProperties"].get("assetType") == "related-crypto-material")


def bump_upstream(version: str) -> str | None:
    """First integer of the version plus one ("2.93-r1" -> "3.93-r1"): an upstream change."""
    m = re.search(r"\d+", version)
    if m is None:
        return None
    return version[:m.start()] + str(int(m.group()) + 1) + version[m.end():]


def strip_release(version: str, patterns: list[str]) -> str | None:
    for pattern in patterns:
        stripped = re.sub(pattern, "", version)
        if stripped != version:
            return stripped
    return None


def declared_cases(base: str, clean: dict, ops: list[str], bench: dict, cfg: dict, catalogue: dict,
                   taken_names: set[str]) -> list[Case]:
    """M1-M10 over a clean CycloneDX document; operators without a candidate subject yield no case."""
    out: list[Case] = []
    n = bench["samples"]
    for op in ops:
        rng = rng_for(bench["seed"], base, op)
        for k, (label, doc, note) in enumerate(_declared(op, clean, rng, n, bench, cfg, catalogue, taken_names)):
            out.append(Case(base, op, k, label, bom=doc, note=note))
    return out


def _declared(op: str, clean: dict, rng, n: int, bench: dict, cfg: dict, catalogue: dict, taken: set[str]):
    comps = clean["components"]
    if op == "M1":
        for i in _pick(rng, _components(clean, _is_package), n):
            doc = truth.clone(clean)
            name, ref = comps[i]["name"], comps[i]["bom-ref"]
            del doc["components"][i]
            doc["dependencies"] = [d for d in doc["dependencies"] if d["ref"] != ref]
            for d in doc["dependencies"]:
                d["dependsOn"] = [x for x in d["dependsOn"] if x != ref]
            yield ("S1", name), doc, {}
    elif op == "M2":
        names = sorted(set(bench["phantom_names"]) - taken - {c["name"] for c in comps})
        for name in _pick(rng, names, n):
            doc = truth.clone(clean)
            doc["components"].append({"type": "library", "bom-ref": truth.package_ref(name), "name": name,
                                      "version": "1.0-r1", "supplier": dict(truth.SUPPLIER),
                                      "purl": f"pkg:openwrt/{name}@1.0-r1"})
            yield ("S2", name), doc, {}
    elif op in ("M3", "M4"):
        change = (bump_upstream if op == "M3" else
                  lambda v: strip_release(v, cfg["normalize"]["release_suffixes"]))
        cands = _components(clean, lambda c: _is_package(c) and change(str(c.get("version", ""))) is not None)
        for i in _pick(rng, cands, n):
            doc = truth.clone(clean)
            old = doc["components"][i]["version"]
            doc["components"][i]["version"] = change(old)
            yield ("S3b" if op == "M3" else "S3a", comps[i]["name"]), doc, {"from": old, "to": change(old)}
    elif op == "M5":
        names = {c["bom-ref"]: c["name"] for c in comps if "bom-ref" in c}
        edges = sorted((d["ref"], x) for d in clean["dependencies"] for x in d["dependsOn"])
        for src, dst in _pick(rng, edges, n):
            doc = truth.clone(clean)
            for d in doc["dependencies"]:
                if d["ref"] == src:
                    d["dependsOn"] = [x for x in d["dependsOn"] if x != dst]
            yield ("S4", f"{names[src]}->{names[dst]}"), doc, {}
    elif op == "M6":
        for i in _pick(rng, _components(clean, lambda c: _is_package(c) and c.get("licenses")), n):
            doc = truth.clone(clean)
            found = comps[i]["licenses"][0]["expression"]
            new = next(x for x in bench["license_swap"] if x not in found)
            doc["components"][i]["licenses"] = [{"expression": new}]
            yield ("S6", comps[i]["name"]), doc, {"from": found, "to": new}
    elif op == "M7":
        for i in _pick(rng, _components(clean, _is_package), n):
            doc = truth.clone(clean)
            for key in ("purl", "supplier", "hashes"):
                doc["components"][i].pop(key, None)
            yield ("S7", comps[i]["name"]), doc, {}
    elif op == "M8":
        for i in _pick(rng, _components(clean, _is_algorithm), n):
            doc = truth.clone(clean)
            del doc["components"][i]
            yield ("C4", comps[i]["bom-ref"].split(":", 1)[1]), doc, {}
    elif op == "M9":
        declared = {c["bom-ref"].split(":", 1)[1] for c in comps if _is_algorithm(c)}
        free = [a for a in sorted(catalogue["algorithms"]) if a not in declared and truth.algorithm_name(a, catalogue)]
        for alg in _pick(rng, free, n):
            doc = truth.clone(clean)
            doc["components"].append({"type": "cryptographic-asset", "bom-ref": f"crypto:{alg}",
                                      "name": truth.algorithm_name(alg, catalogue),
                                      "cryptoProperties": {"assetType": "algorithm"}})
            yield ("C4", alg), doc, {}
    elif op == "M10":
        for i in _pick(rng, _components(clean, _is_material), n):
            doc = truth.clone(clean)
            props = doc["components"][i]["cryptoProperties"]["relatedCryptoMaterialProperties"]
            old = props["size"]
            props["size"] = old * 2
            where = comps[i]["evidence"]["occurrences"][0]
            yield ("C4", where["location"]), doc, {"offset": where.get("offset"), "from": old, "to": old * 2}


def release_cases(base: str, release: ReleaseDocs, embedded: set[str], policy: dict, bench: dict,
                  ops: list[str]) -> list[Case]:
    """M11-M14 over the ESPHome release documents (the device's AI-BOM)."""
    out: list[Case] = []
    n = bench["samples"]
    matched = sorted(m.model_id for m in release.models if m.model_sha256 in embedded)
    for op in ops:
        rng = rng_for(bench["seed"], base, op)
        if op in ("M11", "M13", "M14"):
            chosen = [(mid, None) for mid in _pick(rng, matched, n)]
        else:  # M12: a required metadata field the manifest does carry
            pairs = [(m.model_id, r) for m in sorted(release.models, key=lambda m: m.model_id)
                     for r in policy["ai_model_metadata"]["required"]
                     if any(m.manifest.get(k) not in (None, "", [], {}) for k in r["manifest_keys"])]
            chosen = _pick(rng, pairs, n)
        for k, (mid, req) in enumerate(chosen):
            docs = copy.deepcopy(release)
            model = next(m for m in docs.models if m.model_id == mid)
            if op == "M11":
                label = ("A1", model.model_sha256[:16])
                docs.models.remove(model)
            elif op == "M12":
                for key in req["manifest_keys"]:
                    model.manifest.pop(key, None)
                label = ("A2", f"{mid}:{req['field']}")
            elif op == "M13":
                model.model_sha256 = hashlib.sha256(model.model_sha256.encode()).hexdigest()
                label = ("X3", mid)
            else:
                model.manifest.setdefault("micro", {})["minimum_esphome_version"] = bench["inject"]["runtime_bump"]
                label = ("A3", mid)
            out.append(Case(base, op, k, label, release=docs))
    return out


class Keys:
    """Keys generated once per run (RSA generation is the slow part); certificates are new every case."""

    def __init__(self, bench: dict):
        self.ca = synth.new_key("rsa", bench["inject"]["strong_rsa_bits"])
        self.leaf = synth.new_key("rsa", bench["inject"]["strong_rsa_bits"])
        self.weak = synth.new_key("rsa", bench["inject"]["weak_rsa_bits"])
        self.private = synth.new_key("ec")


def inject_cases(base: str, ops: list[str], bench: dict, keys: Keys, now: datetime, shown: str | None = None) -> list[Case]:
    """E1-E4. ``shown`` = the path the scanner reports for an injected artefact (the image itself for a
    monolithic ESP32 image; None = the injected file's own path in a root filesystem)."""
    out: list[Case] = []
    cfg = bench["inject"]
    for op in ops:
        rng = rng_for(bench["seed"], base, op)
        for k in range(bench["samples"]):
            path = cfg[op].format(k=k)
            cn = f"triadbench-{op.lower()}-{k}.example"
            if op == "E1":
                days = tuple(cfg["expired_days"])
                data = synth.pem(synth.cert(cn, keys.leaf, now, "triadbench-ca", keys.ca, days))
                label = ("C3", f"CN={cn}")
            elif op == "E2":
                data = synth.pem(synth.cert(cn, keys.weak, now, "triadbench-ca", keys.ca))
                label = ("C2", f"CN={cn}")
            elif op == "E3":
                data = synth.key_pem(keys.private)
                label = ("C5", shown or path)
            else:
                data = synth.build_tflite(payload=rng.randbytes(64), description=cn)
                label = ("A1", hashlib.sha256(data).hexdigest()[:16])
            out.append(Case(base, op, k, label, inject=(path, data)))
    return out
