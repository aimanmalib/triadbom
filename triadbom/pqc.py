"""Post-quantum readiness view of the CBOM evidence (paper Sec. 5, RQ1 follow-up).

The stored corpus records (``evidence/openwrt``) keep counts, not names: how many algorithms, SSH names and CA
certificates each image holds, plus the package versions and, in the static-crypto rows, the SHA-256 of the SSH
server binary. The names come from reference root filesystems that were unpacked earlier (no download here):
each image is linked to a reference by the strongest basis the stored record allows.

  same-binary   the image's SSH server binary has the reference's SHA-256 (same bytes, same names)
  same-package  same SSH server / CA bundle package version and the same stored count as the reference
  unverifiable  no reference, or the stored count differs from the reference (the names were not kept)

Every label is NEEDS-REVIEW: an advertised name or a CA anchor shows capability, not a negotiated session.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from pathlib import Path
from typing import Any

from triadbom import config
from triadbom.evidence import certs, crypto, elf, packages

UNVERIFIABLE = "unverifiable"


def classes(cfg: dict) -> list[str]:
    return sorted(set(cfg["classes"].values()) | set(cfg["key_types"].values()))


def classify(algorithm_ids, cfg: dict) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for alg in sorted(set(algorithm_ids)):
        out.setdefault(cfg["classes"].get(alg, "unclassified"), []).append(alg)
    return out


def release_of(root: Path) -> str:
    """DISTRIB_RELEASE of an unpacked OpenWrt root filesystem ('' when absent)."""
    path = root / "etc" / "openwrt_release"
    if not path.is_file():
        return ""
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("DISTRIB_RELEASE="):
            return line.split("=", 1)[1].strip().strip("'\"")
    return ""


def reference(root: Path, catalogue: dict | None = None) -> dict[str, Any]:
    """Names behind the stored counts, read from one unpacked root filesystem."""
    catalogue = catalogue or config.load("algorithms")
    cfg = catalogue["pqc"]
    found = crypto.scan_rootfs(root, elf.scan(root), catalogue)
    cert_list, _keys = certs.scan_rootfs(root, catalogue["files"])
    unique = {c.fingerprint: c for c in cert_list}
    db = packages.read(root)
    hosts = sorted({ev.artifact_path for ev in found.protocol})
    names = sorted({ev.subject for ev in found.protocol})
    pkg = {role: db.packages[name].version if name in db.packages else ""
           for role, name in cfg["reference_packages"].items()}
    return {
        "release": release_of(root),
        "package_db_sha256": db.sha256,
        "packages": pkg,
        "ssh_hosts": {h: hashlib.sha256((root / h.lstrip("/")).read_bytes()).hexdigest() for h in hosts},
        "algorithms": classify(found.by_algorithm(), cfg),
        "algorithm_count": len(found.by_algorithm()),
        "ssh_names": names,
        "ssh_count": len(found.protocol),
        "hybrid_ssh_kex": [n for n in names if n in cfg["hybrid_ssh_kex"]],
        "certificates": len(unique),
        "ca_by_key_type": dict(sorted(Counter(f"{c.key_type}-{c.key_bits}" for c in unique.values()
                                              if c.is_ca).items())),
        "ca_by_class": dict(sorted(Counter(cfg["key_types"].get(c.key_type, "unclassified")
                                           for c in unique.values() if c.is_ca).items())),
    }


def _found_version(record: dict, package: str) -> str:
    rows = record.get("findings", {}).get("S3a/CONFIRMED/version", {}).get("rows", [])
    return next((r[2] for r in rows if r[0] == package), "")


def _link(record: dict, static_row: dict | None, refs: list[dict], role: str, count_key: str,
          ref_count_key: str, cfg: dict) -> tuple[str, dict | None, str]:
    """Basis that links one image to a reference for one role (ssh | ca) and the reason when it fails."""
    package = cfg["reference_packages"][role]
    version = _found_version(record, package)
    stored = record["evidence"]["crypto"].get(count_key, 0)
    hosts = {h for h, _sha in (static_row or {}).get("hosts", [])} if role == "ssh" else set()
    shas = {sha for _h, sha in (static_row or {}).get("hosts", [])} if role == "ssh" else set()
    for ref in refs:
        if role == "ssh" and shas and shas <= set(ref["ssh_hosts"].values()) and hosts <= set(ref["ssh_hosts"]):
            return "same-binary", ref, ""
    for ref in refs:
        if version and ref["packages"].get(role) == version:
            if stored == ref[ref_count_key]:
                return "same-package", ref, ""
            what = "SSH names" if role == "ssh" else "certificates"
            return UNVERIFIABLE, None, (f"{package} {version} matches a reference, but the image holds {stored} "
                                        f"{what} against {ref[ref_count_key]}; the names were not kept")
    return UNVERIFIABLE, None, f"no reference root filesystem with {package} {version or '(not found)'}"


def assess(key: list[str], record: dict, static_row: dict | None, refs: list[dict],
           catalogue: dict) -> dict[str, Any]:
    """One image: SSH hybrid key exchange and CA key classes, each with its basis."""
    cfg = catalogue["pqc"]
    ssh_basis, ssh_ref, ssh_reason = _link(record, static_row, refs, "ssh", "protocol", "ssh_count", cfg)
    ca_basis, ca_ref, ca_reason = _link(record, static_row, refs, "ca", "certificates", "certificates", cfg)
    pa_rows = record.get("findings", {}).get("C1/NEEDS-REVIEW/protocol_ambiguous", {}).get("rows", [])
    return {
        "key": key,
        "image_sha256": record["image"]["sha256"],
        "ssh_basis": ssh_basis,
        "ssh_reason": ssh_reason,
        "hybrid_ssh_kex": ssh_ref["hybrid_ssh_kex"] if ssh_ref else None,
        "ca_basis": ca_basis,
        "ca_reason": ca_reason,
        "ca_by_class": ca_ref["ca_by_class"] if ca_ref else None,
        "stored_quantum_vulnerable_names": sorted({r[1] for r in pa_rows if cfg["classes"].get(
            catalogue["ssh_names"].get(r[1], {}).get("algorithm", "")) == "quantum-vulnerable"}),
        "label": "NEEDS-REVIEW",
    }


def aggregate(rows: list[dict], refs: list[dict], cfg: dict) -> dict[str, Any]:
    vuln, pq = "quantum-vulnerable", "post-quantum"
    hybrid = [r for r in rows if r["hybrid_ssh_kex"]]
    by_name = Counter(n for r in hybrid for n in r["hybrid_ssh_kex"])
    ca_known = [r for r in rows if r["ca_by_class"] is not None]
    ca_total: Counter = Counter()
    for r in ca_known:
        ca_total.update(r["ca_by_class"])
    return {
        "images": len(rows),
        "labels": dict(Counter(r["label"] for r in rows)),
        "ssh_basis": dict(sorted(Counter(r["ssh_basis"] for r in rows).items())),
        "ssh_hybrid_kex_images": len(hybrid),
        "ssh_hybrid_kex_by_name": {n: by_name.get(n, 0) for n in cfg["hybrid_ssh_kex"]},
        "ssh_classical_only_images": sum(1 for r in rows if r["hybrid_ssh_kex"] == []),
        "ssh_unverifiable_images": sum(1 for r in rows if r["hybrid_ssh_kex"] is None),
        "ssh_unverifiable_reasons": dict(Counter(r["ssh_reason"] for r in rows if r["ssh_reason"])),
        "ca_basis": dict(sorted(Counter(r["ca_basis"] for r in rows).items())),
        "ca_by_key_type": {ref["release"]: ref["ca_by_key_type"] for ref in refs},
        "ca_by_class": {ref["release"]: ref["ca_by_class"] for ref in refs},
        "ca_post_quantum_images": sum(1 for r in ca_known if r["ca_by_class"].get(pq, 0)),
        "ca_quantum_vulnerable_anchor_images": sum(1 for r in ca_known if r["ca_by_class"].get(vuln, 0)),
        "ca_anchors_over_images": dict(sorted(ca_total.items())),
        "by_release": _by_release(rows),
        "images_with_quantum_vulnerable_ssh_name": sum(1 for r in rows if r["stored_quantum_vulnerable_names"]),
    }


def _by_release(rows: list[dict]) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for r in rows:
        rel = out.setdefault(r["key"][0], {"images": 0, "hybrid": 0, "classical_only": 0, "unverifiable": 0,
                                           "same_binary": 0, "same_package": 0})
        rel["images"] += 1
        rel["hybrid" if r["hybrid_ssh_kex"] else "classical_only" if r["hybrid_ssh_kex"] == [] else
            "unverifiable"] += 1
        if r["ssh_basis"] != UNVERIFIABLE:
            rel[r["ssh_basis"].replace("-", "_")] += 1
    return dict(sorted(out.items()))
