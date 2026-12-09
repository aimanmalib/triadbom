"""CBOM layer wiring shared by the root-filesystem and ESP32 scans: evidence -> C1-C5 + X1."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from triadbom import config
from triadbom.declared.cyclonedx import DeclaredDoc
from triadbom.evidence import certs, crypto
from triadbom.evidence.elf import ElfInfo
from triadbom.model import Evidence, Finding
from triadbom.rules import cbom, cross


def _run(image: Evidence, found: crypto.CryptoEvidence, cert_list: list, keys: list, docs: list[DeclaredDoc],
         now: datetime | None) -> dict[str, Any]:
    catalogue = config.load("algorithms")
    cfg, policy = config.load("rules"), config.load("policy")["crypto"]
    when = now or datetime.now(timezone.utc)
    inp = cbom.CbomInput(image, found, cert_list, keys, docs, cfg, policy, catalogue, when)
    findings: list[Finding] = cbom.check(inp)
    findings += cross.crypto_libraries(found.libraries, docs, catalogue, cfg)
    evidence = dict(found.summary(catalogue["locations_per_algorithm"]), scanned_at=when.isoformat(timespec="seconds"),
                    certificates=[c.to_dict() for c, _ in inp.unique_certs], private_keys=[k.to_dict() for k in keys])
    return {"evidence": evidence, "findings": findings}


def extract_rootfs(root: Path, elfs: list[ElfInfo]) -> tuple[crypto.CryptoEvidence, list, list]:
    """Crypto evidence, certificates and keys of a root filesystem (read once, checked against many BOMs)."""
    catalogue = config.load("algorithms")
    found = crypto.scan_rootfs(root, elfs, catalogue)
    cert_list, keys = certs.scan_rootfs(root, catalogue["files"])
    return found, cert_list, keys


def evaluate(image: Evidence, extracted: tuple[crypto.CryptoEvidence, list, list], docs: list[DeclaredDoc],
             now: datetime | None = None) -> dict[str, Any]:
    found, cert_list, keys = extracted
    return _run(image, found, cert_list, keys, docs, now)


def analyse_rootfs(root: Path, elfs: list[ElfInfo], docs: list[DeclaredDoc], image: Evidence,
                   now: datetime | None = None) -> dict[str, Any]:
    return evaluate(image, extract_rootfs(root, elfs), docs, now)


def analyse_blob(data: bytes, docs: list[DeclaredDoc], image: Evidence, now: datetime | None = None) -> dict[str, Any]:
    catalogue = config.load("algorithms")
    found = crypto.scan_blob(data, catalogue, image.artifact_path, image.sha256)
    cert_list, keys = certs.scan_bytes(data, image.artifact_path, image.sha256 or "", catalogue["files"])
    return _run(image, found, cert_list, keys, docs, now)
