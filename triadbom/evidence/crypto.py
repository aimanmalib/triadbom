"""Cryptographic evidence (paper Sec. 3): libraries, algorithms and SSH protocol lists.

Three sources, weakest last:
* the algorithm names compiled into an SSH server (whole NUL-terminated strings) - the server offers them;
* exported symbols of a crypto library (``.dynsym`` read through the dynamic segment, so sstripped
  OpenWrt libraries still work) - the code exists;
* constant tables (S-boxes, initial hash values, round constants) in any binary - the code exists.
Presence is not use: only the protocol list is direct evidence. Libraries compiled into another program are
found by their data tables (``bundles``). Files are read, never executed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from elftools.common.exceptions import ELFError
from elftools.elf.dynamic import DynamicSegment
from elftools.elf.elffile import ELFFile

from triadbom.evidence import bundles
from triadbom.evidence.elf import ElfInfo
from triadbom.model import Evidence
from triadbom.rootfs import resolve

PROTOCOL, SYMBOL, CONSTANT = "protocol-list", "export-symbol", "constant"


@dataclass
class CryptoEvidence:
    libraries: list[Evidence] = field(default_factory=list)  # subject = library name
    algorithms: list[Evidence] = field(default_factory=list)  # subject = algorithm id; method = source
    protocol: list[Evidence] = field(default_factory=list)  # subject = protocol name (e.g. ssh-dss)

    def by_algorithm(self) -> dict[str, list[Evidence]]:
        out: dict[str, list[Evidence]] = {}
        for ev in self.algorithms:
            out.setdefault(ev.subject, []).append(ev)
        return out

    def library_names(self) -> list[str]:
        return sorted({ev.subject for ev in self.libraries})

    def summary(self, max_locations: int) -> dict:
        """Evidence block of a scan result; ``algorithm_locations`` keeps where each algorithm was seen (capped)."""
        found = self.by_algorithm()
        return {"libraries": [ev.__dict__ for ev in self.libraries],
                "algorithms": {alg: sorted({ev.method for ev in evs}) for alg, evs in sorted(found.items())},
                "algorithm_locations": {alg: [{"method": ev.method, "file": ev.artifact_path, "offset": ev.offset}
                                              for ev in evs[:max_locations]] for alg, evs in sorted(found.items())},
                "protocol": [{"name": ev.subject, "file": ev.artifact_path, "offset": ev.offset} for ev in self.protocol]}


def constant_patterns(catalogue: dict) -> list[tuple[dict, bytes]]:
    """(spec, bytes) for every configured constant; 32-bit word tables in both byte orders."""
    out = []
    for spec in catalogue["constants"]:
        if "hex" in spec:
            out.append((spec, bytes.fromhex(spec["hex"])))
            continue
        words = [bytes.fromhex(w) for w in spec["words"]]
        out.append((spec, b"".join(words)))
        out.append((spec, b"".join(w[::-1] for w in words)))
    return out


def constants_in(data: bytes, patterns: list[tuple[dict, bytes]], shown_as: str, sha256: str | None) -> list[Evidence]:
    found, seen = [], set()
    for spec, needle in patterns:
        pos = data.find(needle)
        if pos != -1 and spec["name"] not in seen:
            seen.add(spec["name"])
            found.append(Evidence("crypto-constant", spec["algorithm"], "present", spec["name"], shown_as, pos, sha256,
                                  CONSTANT))
    return found


def ssh_names_in(data: bytes, names: dict, shown_as: str, sha256: str | None) -> list[Evidence]:
    found = []
    for name in sorted(names):
        pos = data.find(b"\x00" + name.encode() + b"\x00")
        if pos != -1:
            found.append(Evidence("protocol", name, "compiled", names[name]["algorithm"], shown_as, pos + 1, sha256,
                                  PROTOCOL))
    return found


def strings_in(data: bytes, libraries: list[dict], shown_as: str, sha256: str | None) -> list[Evidence]:
    """Crypto libraries linked into a monolithic binary (ESP32 app image), by their own strings."""
    found = []
    for lib in libraries:
        for needle in lib["binary_strings"]:
            pos = data.find(needle.encode())
            if pos != -1:
                found.append(Evidence("string", lib["name"], "linked", needle, shown_as, pos, sha256, "binary-string"))
                break
    return found


def exported_symbols(path: Path) -> set[str]:
    """Names of defined dynamic symbols; empty when the file has no dynamic symbol table."""
    names: set[str] = set()
    try:
        with open(path, "rb") as fh:
            elf = ELFFile(fh)
            for segment in elf.iter_segments():
                if isinstance(segment, DynamicSegment):
                    for sym in segment.iter_symbols():
                        if sym["st_shndx"] != "SHN_UNDEF" and sym.name:
                            names.add(sym.name)
                    break
    except (ELFError, ValueError, KeyError, IndexError, OSError, UnicodeDecodeError, AttributeError):
        return set()
    return names


def symbols_in(names: set[str], algorithms: dict, shown_as: str, sha256: str | None) -> list[Evidence]:
    found = []
    for alg, spec in sorted(algorithms.items()):
        for pattern in spec["symbols"]:
            hit = sorted(n for n in names if re.match(pattern, n))
            if hit:
                found.append(Evidence("crypto-symbol", alg, "exported", hit[0], shown_as, None, sha256, SYMBOL))
                break
    return found


def _library_of(soname: str, libraries: list[dict]) -> str | None:
    for lib in libraries:
        if any(re.match(p, soname) for p in lib["sonames"]):
            return lib["name"]
    return None


def scan_rootfs(root: Path, elfs: list[ElfInfo], catalogue: dict) -> CryptoEvidence:
    out = CryptoEvidence()
    patterns = constant_patterns(catalogue)
    protocol_files = {"/" + f: spec for spec in catalogue["protocol_binaries"] for f in spec["files"]}
    for info in elfs:
        path = resolve(root, info.path)
        if path is None:
            continue
        lib = _library_of(info.soname or Path(info.path).name, catalogue["libraries"])
        if lib is not None:
            out.libraries.append(Evidence("elf", lib, "soname", info.soname or Path(info.path).name, info.path, None,
                                          info.sha256, "elf-dynamic"))
            out.algorithms += symbols_in(exported_symbols(path), catalogue["algorithms"], info.path, info.sha256)
        data = path.read_bytes()
        out.algorithms += constants_in(data, patterns, info.path, info.sha256)
        if info.path in protocol_files:
            out.protocol += ssh_names_in(data, catalogue["ssh_names"], info.path, info.sha256)
    known = {ev.artifact_path for ev in out.libraries}
    out.libraries += bundles.scan_rootfs(root, elfs, catalogue["static_bundles"], known)
    for ev in out.protocol:
        out.algorithms.append(Evidence("protocol", catalogue["ssh_names"][ev.subject]["algorithm"], "compiled",
                                       ev.subject, ev.artifact_path, ev.offset, ev.sha256, PROTOCOL))
    return out


def scan_blob(data: bytes, catalogue: dict, shown_as: str, sha256: str | None) -> CryptoEvidence:
    """Monolithic firmware (ESP32 app image): library strings and constant tables only."""
    return CryptoEvidence(libraries=strings_in(data, catalogue["libraries"], shown_as, sha256),
                          algorithms=constants_in(data, constant_patterns(catalogue), shown_as, sha256))
