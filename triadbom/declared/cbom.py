"""Declared CBOM: CycloneDX 1.6 ``cryptographic-asset`` components as claims (PRD 5.4, rule C4).

An asset's name is mapped to an algorithm id of ``data/algorithms.json`` by alias prefix after
removing punctuation ("AES-128-GCM" -> aes, "SHA-256" -> sha256, "TripleDES" -> 3des).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from triadbom.model import Claim


@dataclass(frozen=True)
class DeclaredCrypto:
    name: str
    asset_type: str  # algorithm | certificate | protocol | related-crypto-material
    algorithm: str | None  # algorithm id, None when the name maps to none
    pointer: str
    source_file: str
    size: int | None = None  # declared key size (related-crypto-material)
    locations: tuple[tuple[str, int | None], ...] = ()  # evidence.occurrences[]: (location, offset) in the image

    def claim(self) -> Claim:
        return Claim("cbom", self.name, "present", self.algorithm or self.name, self.source_file, self.pointer)


def squash(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def algorithm_id(name: str, algorithms: dict) -> str | None:
    """Longest alias that prefixes the squashed name wins (so "desede" beats "des")."""
    key = squash(name)
    best, best_len = None, 0
    for alg, spec in algorithms.items():
        for alias in spec["aliases"]:
            a = squash(alias)
            if a and key.startswith(a) and len(a) > best_len:
                best, best_len = alg, len(a)
    return best


def _walk(items, pointer: str, source_file: str, algorithms: dict, out: list[DeclaredCrypto]) -> None:
    for i, entry in enumerate(items or []):
        here = f"{pointer}/{i}"
        if entry.get("type") == "cryptographic-asset":
            props = entry.get("cryptoProperties") or {}
            name = str(entry.get("name", ""))
            asset = str(props.get("assetType", ""))
            alg = algorithm_id(name, algorithms) if asset in ("algorithm", "") else None
            size = (props.get("relatedCryptoMaterialProperties") or {}).get("size")
            where = tuple((str(o["location"]), o.get("offset") if isinstance(o.get("offset"), int) else None)
                          for o in (entry.get("evidence") or {}).get("occurrences", []) or [] if o.get("location"))
            out.append(DeclaredCrypto(name, asset, alg, here, source_file,
                                      size if isinstance(size, int) and not isinstance(size, bool) else None, where))
        _walk(entry.get("components"), f"{here}/components", source_file, algorithms, out)


def parse(doc: dict, source_file: str, algorithms: dict) -> list[DeclaredCrypto]:
    out: list[DeclaredCrypto] = []
    _walk(doc.get("components"), "/components", source_file, algorithms, out)
    return out
