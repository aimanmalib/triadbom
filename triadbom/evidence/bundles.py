"""Statically bundled crypto libraries: code linked into another program, with no file or soname of its own.

Dropbear, for example, carries its own copies of LibTomCrypt and LibTomMath. A stripped static copy leaves no
symbol and often no version string, but its data tables survive linking:

* a LibTomCrypt hash descriptor stores the hash OID as an array of native words (``unsigned long OID[16]``)
  followed by the OID length, a layout DER-encoding libraries (OpenSSL, mbedTLS) do not use;
* LibTomMath keeps a table of the first small primes as native words (``mp_digit``).

Markers are searched as 32- and 64-bit words in both byte orders. A marker alone is NEEDS-REVIEW evidence
(the table could come from another library); a version string of the library itself raises it to CONFIRMED.
Files are read, never executed.
"""

from __future__ import annotations

import re
import struct
from pathlib import Path

from triadbom.evidence.elf import ElfInfo
from triadbom.model import Evidence
from triadbom.rootfs import resolve

METHOD = "static-bundle"
_FORMATS = {(4, "big"): ">I", (4, "little"): "<I", (8, "big"): ">Q", (8, "little"): "<Q"}


def _words(values: list[int], fmt: str) -> bytes:
    return b"".join(struct.pack(fmt, v) for v in values)


def marker_patterns(spec: dict) -> list[bytes]:
    """Byte patterns of one marker: its word array (padded and length-suffixed when configured) in every layout."""
    values = list(spec["words"])
    if spec.get("pad_to"):
        values += [0] * (spec["pad_to"] - len(values)) + [len(spec["words"])]
    return [_words(values, fmt) for fmt in _FORMATS.values()]


def find_bundles(data: bytes, bundles: list[dict], shown_as: str, sha256: str | None) -> list[Evidence]:
    """One evidence item per bundled library found in ``data``: version string first, else the first marker."""
    found = []
    for lib in bundles:
        version = None
        for pattern in lib["version_patterns"]:
            m = re.search(pattern.encode(), data)
            if m:
                version = (m.group(1).decode("ascii", "replace"), m.start())
                break
        markers = [(spec["name"], pos) for spec in lib["markers"]
                   for pos in (min((p for p in (data.find(b) for b in marker_patterns(spec)) if p != -1),
                                   default=-1),) if pos != -1]
        if version is not None:
            found.append(Evidence("static-bundle", lib["library"], "version", version[0], shown_as, version[1], sha256,
                                  METHOD))
        elif markers:
            name, pos = markers[0]
            found.append(Evidence("static-bundle", lib["library"], "marker", name, shown_as, pos, sha256, METHOD))
    return found


def scan_rootfs(root: Path, elfs: list[ElfInfo], bundles: list[dict], skip: set[str]) -> list[Evidence]:
    """Bundled libraries in every ELF file except those already identified as the library itself (``skip``)."""
    out: list[Evidence] = []
    for info in elfs:
        if info.path in skip:
            continue
        path = resolve(root, info.path)
        if path is not None:
            out += find_bundles(path.read_bytes(), bundles, info.path, info.sha256)
    return out


def is_versioned(ev: Evidence) -> bool:
    return ev.method == METHOD and ev.attribute == "version"
