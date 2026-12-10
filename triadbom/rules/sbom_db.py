"""Package-database checks S8-S11 (paper Sec. 3.4 and Appendix A): evidence the image's own package database
cannot hide. They run once per image, before any declared document is compared, because every S rule trusts that
database.

S8  code on disk that no installed package owns (CONFIRMED).
S9  a database entry whose listed file is not in the image (CONFIRMED).
S10 a file whose content differs from the digest the database records (CONFIRMED); UNVERIFIABLE when the format
    records no per-file digest (opkg).
S11 an installed version later than every version the publisher's index for this release and target lists
    (CONFIRMED): release feeds are rebuilt after a release and only move forward, so an installed version ahead of
    the feed was not published (the typical false claim is "already patched"). Older, unordered and unlisted
    versions are counted, not reported: feed rebuilds and ABI renames produce them on unmodified images.
    Skipped without an index.
"""

from __future__ import annotations

from triadbom.evidence.integrity import Integrity
from triadbom.evidence.packages import PackageDb
from triadbom.evidence.publisher import PublisherIndex, newer
from triadbom.model import CONFIRMED, UNVERIFIABLE, Evidence, Finding


def _finding(cfg: dict, rule: str, verdict: str, key: str, evidence: list[Evidence], **params) -> Finding:
    return Finding(rule, cfg["rules"][rule]["taxonomy"], verdict, f"finding.{rule}.{key}", evidence, params=params)


def unowned_code(cfg: dict, integ: Integrity) -> list[Finding]:
    return [_finding(cfg, "S8", CONFIRMED, "unowned", [ev], file=ev.subject, database=integ.kind)
            for ev in integ.unowned]


def missing_files(cfg: dict, db: PackageDb, integ: Integrity) -> list[Finding]:
    shown = cfg["integrity"]["evidence_per_finding"]
    out = []
    for name, paths in sorted(integ.missing.items()):
        pkg = db.packages[name]
        ev = [pkg.evidence("files", len(pkg.files))] + [
            Evidence("file", p, "present", False, p, None, None, "lstat") for p in paths[:shown]]
        out.append(_finding(cfg, "S9", CONFIRMED, "missing", ev, package=name, files=len(paths), first=paths[0]))
    return out


def digest_mismatches(cfg: dict, db: PackageDb, integ: Integrity) -> list[Finding]:
    if not db.present:
        return []
    if integ.digest_reason:
        ev = Evidence("package", db.path, "per-file-digest", None, db.path, None, db.sha256, f"{db.kind}-db")
        return [_finding(cfg, "S10", UNVERIFIABLE, "no_digests", [ev], database=db.kind, reason=integ.digest_reason)]
    shown = cfg["integrity"]["evidence_per_finding"]
    return [_finding(cfg, "S10", CONFIRMED, "mismatch", [db.packages[name].evidence("files", len(evs))] + evs[:shown],
                     package=name, files=len(evs), first=evs[0].subject)
            for name, evs in sorted(integ.mismatched.items())]


def published_versions(index: PublisherIndex, pkg) -> set[str] | None:
    """Versions the index lists for the package, under its own name or a name it provides: feeds list ABI-versioned
    libraries without the ABI suffix (``libjson-c5`` provides ``libjson-c``)."""
    for name in [pkg.name, *pkg.provides]:
        if name in index.versions:
            return index.versions[name]
    return None


def publisher_comparison(db: PackageDb, index: PublisherIndex) -> dict[str, list[str]]:
    """Installed packages by relation to the publisher index: equal, older, ahead, unordered, unlisted."""
    out: dict[str, list[str]] = {k: [] for k in ("equal", "older", "ahead", "unordered", "unlisted")}
    for pkg in sorted(db.packages.values(), key=lambda p: p.name):
        published = published_versions(index, pkg)
        if published is None:
            out["unlisted"].append(pkg.name)
        elif pkg.version in published:
            out["equal"].append(pkg.name)
        else:
            order = [newer(pkg.version, v) for v in published]
            out["ahead" if all(order) else "older" if False in order else "unordered"].append(pkg.name)
    return out


def publisher_mismatches(cfg: dict, db: PackageDb, index: PublisherIndex | None) -> list[Finding]:
    if index is None or not db.present:
        return []
    source = ", ".join(s["file"] for s in index.sources)
    out = []
    for name in publisher_comparison(db, index)["ahead"]:
        pkg = db.packages[name]
        published = sorted(published_versions(index, pkg))
        ev = Evidence("index", name, "version", published, source, None, None, "publisher-index")
        out.append(_finding(cfg, "S11", CONFIRMED, "ahead", [pkg.evidence("version", pkg.version), ev],
                            package=name, version=pkg.version, published=", ".join(published)))
    return out


def check(cfg: dict, db: PackageDb, integ: Integrity, index: PublisherIndex | None = None) -> list[Finding]:
    return (unowned_code(cfg, integ) + missing_files(cfg, db, integ) + digest_mismatches(cfg, db, integ)
            + publisher_mismatches(cfg, db, index))
