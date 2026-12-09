"""Statically bundled crypto across the OpenWrt corpus: one compact row per image, then the aggregate.

Used by ``experiments/rq1_static_crypto.py``. A row records which ELF files carry LibTomCrypt / LibTomMath
markers, how the evidence was labelled, whether any declared document names the library, and the X1 findings
the shipped rule produces for that image against its published SBOM and device profile.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from triadbom import config
from triadbom.declared.cyclonedx import DeclaredDoc
from triadbom.evidence import bundles, crypto, elf, packages
from triadbom.rules import cross

SCHEMA = "triadbom.rq1-static-crypto/1"
LIBRARIES = ("libtomcrypt", "libtommath")


def image_row(target: dict, root: Path, docs: list[DeclaredDoc]) -> dict[str, Any]:
    catalogue, cfg = config.load("algorithms"), config.load("rules")
    elfs = elf.scan(root)
    found = crypto.scan_rootfs(root, elfs, catalogue)
    bundled = [ev for ev in found.libraries if ev.method == bundles.METHOD]
    db = packages.read(root)
    dropbear = db.packages.get("dropbear")
    sha = {e.path: e.sha256 for e in elfs}
    x1 = cross.crypto_libraries(found.libraries, docs, catalogue, cfg)
    names = [c.name.lower() for d in docs for c in d.components]
    return {
        "key": [target["release"], target["subtarget"], target["profile"]],
        "image_sha256": target["sha256"],
        "dropbear_package": dropbear.version if dropbear else None,
        "hosts": sorted({(ev.artifact_path, sha.get(ev.artifact_path)) for ev in bundled}),
        "libraries": {ev.subject: {"label": ev.attribute, "value": ev.value, "host": ev.artifact_path}
                      for ev in bundled},
        "declared": {lib: any(lib in n for n in names) for lib in LIBRARIES},
        "x1": sorted({(f.message_key.rsplit(".", 1)[-1], f.verdict, f.params.get("library", "")) for f in x1}),
    }


def aggregate(rows: list[dict], planned: int, v1_x1_confirmed: int) -> dict[str, Any]:
    with_lib = {lib: [r for r in rows if lib in r["libraries"]] for lib in LIBRARIES}
    hosts = Counter(path for r in rows for path, _ in r["hosts"])
    x1 = Counter(f"{key}/{verdict}" for r in rows for key, verdict, _ in r["x1"])
    return {
        "schema": SCHEMA,
        "images_planned": planned,
        "images_scanned": len(rows),
        "images_with_dropbear": sum(1 for r in rows if r["dropbear_package"]),
        "dropbear_versions": dict(sorted(Counter(r["dropbear_package"] for r in rows if r["dropbear_package"]).items())),
        "images_with_libtomcrypt": len(with_lib["libtomcrypt"]),
        "images_with_libtommath": len(with_lib["libtommath"]),
        "labels": {lib: dict(sorted(Counter(r["libraries"][lib]["label"] for r in rs).items()))
                   for lib, rs in with_lib.items()},
        "host_files": dict(sorted(hosts.items())),
        "distinct_host_binaries": len({h for r in rows for _, h in r["hosts"]}),
        "images_declaring": {lib: sum(1 for r in rows if r["declared"][lib]) for lib in LIBRARIES},
        "x1_findings": dict(sorted(x1.items())),
        "v1_x1_confirmed_corpus": v1_x1_confirmed,
        "rows": rows,
    }
