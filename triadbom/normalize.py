"""Name, version and licence normalisation between installed packages and declared components (PRD K6).

Order: exact name, then the package's origin (apk ``o:`` / opkg ``Source:``) when no other package
shares that origin, then an ABI-suffix
strip that is accepted only when the base name is declared; each declared component is matched once; the last one is heuristic and is
reported as NEEDS-REVIEW. Patterns live in ``data/rules.json`` ("normalize").
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from triadbom.declared.cyclonedx import DeclaredComponent, DeclaredDoc
from triadbom.evidence.packages import Package, PackageDb

EXACT, ORIGIN, ABI = "exact", "origin", "abi"
VERSION_EQUAL, VERSION_RELEASE, VERSION_UPSTREAM = "equal", "release-suffix", "upstream"


@dataclass
class Match:
    package: Package
    component: DeclaredComponent
    method: str


@dataclass
class Matching:
    matches: list[Match] = field(default_factory=list)
    unmatched_packages: list[Package] = field(default_factory=list)
    unmatched_components: list[DeclaredComponent] = field(default_factory=list)


def abi_bases(pkg: Package, abi_pattern: str) -> list[str]:
    """Candidate base names of an ABI-versioned library package (libjson-c5 -> libjson-c)."""
    bases = [alias for alias in pkg.provides if alias != pkg.name and pkg.name.startswith(alias)]
    if pkg.abi_version and pkg.name.endswith(pkg.abi_version):
        bases.append(pkg.name[: -len(pkg.abi_version)])
    match = re.match(abi_pattern, pkg.name)
    if match:
        bases.append(match.group("base"))
    return [b for i, b in enumerate(bases) if b and b not in bases[:i]]


def match(db: PackageDb, doc: DeclaredDoc, cfg: dict) -> Matching:
    declared = doc.by_name()
    result = Matching()
    used: set[str] = set()
    pending = []
    for pkg in sorted(db.packages.values(), key=lambda p: p.name):
        if pkg.name in declared:
            result.matches.append(Match(pkg, declared[pkg.name], EXACT))
            used.add(pkg.name)
        else:
            pending.append(pkg)
    origin_count: dict[str, int] = {}
    for pkg in pending:
        origin_count[pkg.origin_name] = origin_count.get(pkg.origin_name, 0) + 1
    rest = []
    for pkg in pending:  # an origin shared by several packages is ambiguous and is not used
        origin = pkg.origin_name
        if origin in declared and origin not in used and origin_count[origin] == 1:
            result.matches.append(Match(pkg, declared[origin], ORIGIN))
            used.add(origin)
        else:
            rest.append(pkg)
    for pkg in rest:
        base = next((b for b in abi_bases(pkg, cfg["abi_suffix"]) if b in declared and b not in used), None)
        if base is not None:
            result.matches.append(Match(pkg, declared[base], ABI))
            used.add(base)
        else:
            result.unmatched_packages.append(pkg)
    matched = {m.component.name for m in result.matches}
    result.unmatched_components = [c for c in doc.components if c.name not in matched]
    return result


def compare_versions(installed: str, declared: str, cfg: dict) -> str:
    """equal, release-suffix (S3a: only the packaging release/build suffix differs) or upstream (S3b)."""
    if installed == declared:
        return VERSION_EQUAL
    stripped = installed
    for pattern in cfg["release_suffixes"]:
        stripped = re.sub(pattern, "", stripped)
    return VERSION_RELEASE if stripped == declared else VERSION_UPSTREAM


def license_terms(value: str | list[str], cfg: dict) -> frozenset[str]:
    """Licence identifiers as a set, with the configured operator words removed."""
    text = " ".join(value) if isinstance(value, list) else value
    words = re.split(r"[\s,()]+", text)
    return frozenset(w for w in words if w and w.upper() not in cfg["license_operators"])


def canonical_license(term: str, cfg: dict) -> str:
    return cfg["license_aliases"].get(term, term)


def compare_licenses(installed: str, declared: list[str], cfg: dict) -> str:
    """equal, spelling (same licences once SPDX aliases are applied) or different."""
    a, b = license_terms(installed, cfg), license_terms(declared, cfg)
    if a == b:
        return "equal"
    if {canonical_license(t, cfg) for t in a} == {canonical_license(t, cfg) for t in b}:
        return "spelling"
    return "different"
