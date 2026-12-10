"""SBOM rules S1-S4, S6, S7 (paper Appendix A). S5 (vulnerable component) is added with the NVD layer.

Every function returns findings for one declared CycloneDX document. ``gap`` separates the
granularity gap (target-wide BOM vs. this device's composition) from the accuracy gap.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from triadbom import normalize
from triadbom.declared.cyclonedx import DeclaredComponent, DeclaredDoc
from triadbom.evidence.elf import ElfInfo
from triadbom.evidence.packages import Package, PackageDb
from triadbom.model import CONFIRMED, NEEDS_REVIEW, Evidence, Finding
from triadbom.rootfs import resolve

GRANULARITY, ACCURACY = "granularity", "accuracy"


@dataclass
class SbomInput:
    root: Path
    db: PackageDb
    elfs: list[ElfInfo]
    strings: list[Evidence]
    firmware: list[Evidence]
    cfg: dict
    device_packages: set[str] | None = None  # closure of the profiles.json composition, when given
    bundled: set[str] = field(default_factory=set)  # libraries found compiled into another binary (static-bundle)
    owners: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.owners = self.db.owners()


def _finding(cfg: dict, rule: str, verdict: str, key: str, evidence: list[Evidence],
             claim=None, **params) -> Finding:
    return Finding(rule, cfg["rules"][rule]["taxonomy"], verdict, f"finding.{rule}.{key}", evidence, claim,
                   params=params)


def _gap(inp: SbomInput, name: str) -> str:
    return GRANULARITY if inp.device_packages is not None and name in inp.device_packages else ACCURACY


def _firmware_files(pkg: Package, dirs: list[str]) -> list[str]:
    prefixes = tuple("/" + d.strip("/") + "/" for d in dirs)
    return [f for f in pkg.files if f.startswith(prefixes)]


def missing_components(inp: SbomInput, doc: DeclaredDoc, m: normalize.Matching) -> list[Finding]:
    """S1: installed but not declared (CONFIRMED); declared only under an ABI base name (NEEDS-REVIEW)."""
    out = [_finding(inp.cfg, "S1", CONFIRMED, "undeclared", [pkg.evidence("installed", pkg.version)],
                    package=pkg.name, version=pkg.version, document=doc.source_file, gap=_gap(inp, pkg.name))
           for pkg in m.unmatched_packages]
    out += [_finding(inp.cfg, "S1", NEEDS_REVIEW, "abi_name", [mt.package.evidence("installed", mt.package.version)],
                     mt.component.claim("present"), package=mt.package.name, declared=mt.component.name)
            for mt in m.matches if mt.method == normalize.ABI]
    if not inp.db.present:
        declared = {c.name for c in doc.components}
        out += [_finding(inp.cfg, "S1", NEEDS_REVIEW, "string_only", [ev], component=ev.subject, version=ev.value,
                         document=doc.source_file)
                for ev in inp.strings if ev.subject not in declared]
    else:
        out += [_finding(inp.cfg, "S1", NEEDS_REVIEW, "unowned_elf",
                         [Evidence("elf", elf.path, "owner", None, elf.path, None, elf.sha256, "package-file-lists")],
                         file=elf.path, document=doc.source_file)
                for elf in inp.elfs if elf.path not in inp.owners]
    return out


def phantom_components(inp: SbomInput, doc: DeclaredDoc, m: normalize.Matching) -> list[Finding]:
    """S2: declared but absent from the package database (NEEDS-REVIEW when there is no database). A library
    found compiled into another binary is present without a package of its own, so it is not phantom."""
    if inp.db.present:
        verdict, key = CONFIRMED, "phantom"
        evidence = lambda c: [inp.db.absence(c.name)]  # noqa: E731
    else:
        verdict, key = NEEDS_REVIEW, "no_database"
        evidence = lambda c: [Evidence("image", c.name, "package-database", None, "/", None, None,  # noqa: E731
                                       "package-database-search")]
    index = inp.db.provider_index()
    return [_finding(inp.cfg, "S2", verdict, key, evidence(c), c.claim("present"), component=c.name,
                     document=doc.source_file, gap=GRANULARITY if doc.kind == "cyclonedx" and inp.device_packages is not None
                     and c.name not in inp.device_packages else ACCURACY)
            for c in m.unmatched_components if c.name not in index and c.name not in inp.bundled]


def wrong_versions(inp: SbomInput, doc: DeclaredDoc, m: normalize.Matching) -> list[Finding]:
    """S3a (packaging release suffix only) and S3b (upstream version), plus string-only NEEDS-REVIEW."""
    out = []
    for mt in m.matches:
        if not mt.component.version:
            continue
        kind = normalize.compare_versions(mt.package.version, mt.component.version, inp.cfg["normalize"])
        if kind == normalize.VERSION_EQUAL:
            continue
        rule = "S3a" if kind == normalize.VERSION_RELEASE else "S3b"
        out.append(_finding(inp.cfg, rule, CONFIRMED, "version", [mt.package.evidence("version", mt.package.version)],
                            mt.component.claim("version", mt.component.version), component=mt.component.name,
                            declared=mt.component.version, found=mt.package.version))
    declared = doc.by_name()
    for ev in inp.strings:
        comp = declared.get(ev.subject)
        if comp and comp.version and not comp.version.startswith(str(ev.value)):
            out.append(_finding(inp.cfg, "S3b", NEEDS_REVIEW, "string_version", [ev], comp.claim("version", comp.version),
                                component=comp.name, declared=comp.version, found=ev.value))
    return out


def _library_owner(inp: SbomInput, name: str) -> str | None:
    for libdir in inp.cfg["library_dirs"]:
        link = "/" + libdir.strip("/") + "/" + name
        if link in inp.owners:
            return inp.owners[link]
        target = resolve(inp.root, link)
        if target is not None:
            owner = inp.owners.get("/" + target.relative_to(inp.root).as_posix())
            if owner:
                return owner
    return None


def undeclared_dependencies(inp: SbomInput, doc: DeclaredDoc, m: normalize.Matching) -> list[Finding]:
    """S4: an ELF NEEDED edge whose provider is undeclared or whose edge is missing from the BOM."""
    comp_of = {mt.package.name: mt.component for mt in m.matches}
    out, seen = [], set()
    for elf in inp.elfs:
        consumer = inp.owners.get(elf.path)
        if consumer not in comp_of:
            continue
        for needed in elf.needed:
            provider = _library_owner(inp, needed)
            if provider is None or provider == consumer:
                continue
            src = comp_of[consumer]
            dst = comp_of.get(provider)
            if dst is not None and (dst.name == src.name or (src.ref and dst.ref in doc.dependencies.get(src.ref, []))):
                continue
            key = (src.name, provider)
            if key in seen:
                continue
            seen.add(key)
            ev = Evidence("elf", elf.path, "needed", needed, elf.path, None, elf.sha256, "elf-dynamic")
            out.append(_finding(inp.cfg, "S4", CONFIRMED, "undeclared_provider" if dst is None else "missing_edge", [ev],
                                src.claim("dependencies", doc.dependencies.get(src.ref, [])), component=src.name,
                                provider=provider if dst is None else dst.name, library=needed))
    return out


def wrong_licenses(inp: SbomInput, doc: DeclaredDoc, m: normalize.Matching) -> list[Finding]:
    """S6: licence differs or is missing; undeclared firmware blobs; SPDX spelling only = NEEDS-REVIEW."""
    ncfg, out = inp.cfg["normalize"], []
    for mt in m.matches:
        pkg, comp = mt.package, mt.component
        if not pkg.license:
            continue
        ev = [pkg.evidence("license", pkg.license)]
        if not comp.licenses:
            out.append(_finding(inp.cfg, "S6", CONFIRMED, "missing", ev, comp.claim("licenses", []),
                                component=comp.name, found=pkg.license))
            continue
        kind = normalize.compare_licenses(pkg.license, comp.licenses, ncfg)
        if kind != "equal":
            out.append(_finding(inp.cfg, "S6", CONFIRMED if kind == "different" else NEEDS_REVIEW,
                                kind, ev, comp.claim("licenses", comp.licenses), component=comp.name,
                                declared=" ".join(comp.licenses), found=pkg.license))
    for pkg in m.unmatched_packages:
        files = _firmware_files(pkg, inp.cfg["firmware_dirs"])
        if files:
            out.append(_finding(inp.cfg, "S6", CONFIRMED, "undeclared_firmware",
                                [pkg.evidence("license", pkg.license)] +
                                [ev for ev in inp.firmware if ev.artifact_path in files][:3],
                                package=pkg.name, license=pkg.license or "-", files=len(files),
                                gap=_gap(inp, pkg.name)))
    return out


def unbound_provenance(inp: SbomInput, doc: DeclaredDoc) -> list[Finding]:
    """S7: a declared component carries no hash, supplier or purl that would bind it to a file."""
    fields = inp.cfg["provenance_fields"]
    out = []
    for comp in doc.components:
        values = {"hashes": comp.hashes, "supplier": comp.supplier, "purl": comp.purl}
        if not any(values[f] for f in fields):
            ev = Evidence("document", comp.name, "provenance", fields, doc.source_file, None, doc.sha256, "cyclonedx")
            out.append(_finding(inp.cfg, "S7", CONFIRMED, "unbound", [ev], comp.claim("provenance", None),
                                component=comp.name, fields=", ".join(fields)))
    return out


def check(inp: SbomInput, doc: DeclaredDoc) -> list[Finding]:
    """All SBOM rules for one declared document."""
    m = normalize.match(inp.db, doc, inp.cfg["normalize"])
    if doc.kind == "profiles":
        return phantom_components(inp, doc, m)
    return (missing_components(inp, doc, m) + phantom_components(inp, doc, m) + wrong_versions(inp, doc, m)
            + undeclared_dependencies(inp, doc, m) + wrong_licenses(inp, doc, m) + unbound_provenance(inp, doc))
