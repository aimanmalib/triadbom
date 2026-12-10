"""Evidence that does not trust the package database (paper Sec. 3.4).

The S rules read the installed-package database inside the image. A vendor who edits that database so it agrees
with a wrong SBOM defeats them. This module reads what the database cannot hide: executable files that no
installed package owns, database entries whose file is not in the image, and files whose content no longer has
the digest the database records for it (apk only; opkg records no per-file digests).
"""

from __future__ import annotations

import base64
import hashlib
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

from triadbom.evidence.packages import PackageDb
from triadbom.model import Evidence

ELF_MAGIC = b"\x7fELF"


@dataclass
class Integrity:
    kind: str  # package database kind (apk | opkg | none)
    executables: int = 0
    unowned: list[Evidence] = field(default_factory=list)
    missing: dict[str, list[str]] = field(default_factory=dict)  # package -> listed paths absent from the image
    digests_checked: int = 0
    digests_skipped: int = 0  # symlinks and configuration files
    mismatched: dict[str, list[Evidence]] = field(default_factory=dict)  # package -> evidence per file
    digest_reason: str = ""  # why file digests were not checked ("" when they were)

    def summary(self) -> dict:
        return {"kind": self.kind, "executables": self.executables, "unowned": len(self.unowned),
                "packages_with_missing_files": len(self.missing), "digests_checked": self.digests_checked,
                "digests_skipped": self.digests_skipped, "packages_with_digest_mismatch": len(self.mismatched),
                "digest_reason": self.digest_reason}


def _is_executable(path: Path, mode: int, cfg: dict) -> bool:
    name = path.name
    if mode & 0o111 or name.endswith(tuple(cfg["suffixes"])) or any(x in name for x in cfg["infixes"]):
        return True
    try:
        with path.open("rb") as fh:
            return fh.read(4) == ELF_MAGIC
    except OSError:
        return False


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def executable_files(root: Path, cfg: dict) -> list[str]:
    """'/'-rooted paths of regular files that are code: an execute bit, a library/module suffix or ELF magic.
    The package manager's own metadata directories are skipped (maintainer scripts live there)."""
    skip = tuple("/" + d.strip("/") + "/" for d in cfg["metadata_dirs"])
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            path = Path(dirpath) / name
            rel = "/" + path.relative_to(root).as_posix()
            if rel.startswith(skip):
                continue
            mode = os.lstat(path).st_mode
            if stat.S_ISREG(mode) and _is_executable(path, mode, cfg):
                out.append(rel)
    return out


def _conffiles(root: Path, name: str, cfg: dict) -> tuple[str, ...]:
    """Paths (or directory prefixes ending in '/') the package marks as configuration: edited at build time."""
    out: list[str] = []
    for pattern in cfg["conffile_lists"]:
        path = root / pattern.format(name=name).lstrip("/")
        if path.is_file() and not path.is_symlink():
            out += [line.strip() for line in path.read_text("utf-8", "replace").splitlines() if line.strip()]
    return tuple(out)


def apk_digest_matches(recorded: str, data: bytes, cfg: dict) -> str | None:
    """Name of the digest that ``recorded`` ("Q1"/"Q2" + base64) equals, or None. apk-tools 2 stores SHA-1 and
    apk-tools 3 stores SHA-256 cut to 160 bits under the same "Q1" prefix, so both are tried."""
    prefix, body = recorded[:2], recorded[2:]
    try:
        raw = base64.b64decode(body, validate=True)
    except ValueError:
        return None
    for name in cfg["apk_digests"].get(prefix, []):
        algo, _, bits = name.partition("-")
        digest = hashlib.new(algo, data).digest()
        if raw == (digest[:int(bits) // 8] if bits else digest):
            return name
    return None


def read(root: Path, db: PackageDb, cfg: dict) -> Integrity:
    """Integrity evidence for an unpacked root filesystem and its parsed package database."""
    out = Integrity(db.kind)
    if not db.present:
        return out
    owners = db.owners()
    code = executable_files(root, cfg)
    out.executables = len(code)
    out.unowned = [Evidence("file", rel, "owner", None, rel, None, _sha256(root / rel.lstrip("/")),
                            "package-file-lists") for rel in code if rel not in owners]
    for pkg in sorted(db.packages.values(), key=lambda p: p.name):
        absent = [f for f in pkg.files if not os.path.lexists(root / f.lstrip("/"))]
        if absent:
            out.missing[pkg.name] = absent
    if db.kind != "apk":
        out.digest_reason = cfg["no_digest_reason"].get(db.kind, db.kind)
        return out
    for pkg in sorted(db.packages.values(), key=lambda p: p.name):
        conf = _conffiles(root, pkg.name, cfg)
        for rel, recorded in sorted(pkg.digests.items()):
            path = root / rel.lstrip("/")
            if path.is_symlink() or not path.is_file() or rel in conf or rel.startswith(
                    tuple(c for c in conf if c.endswith("/"))):
                out.digests_skipped += 1
                continue
            data = path.read_bytes()
            out.digests_checked += 1
            if apk_digest_matches(recorded, data, cfg) is None:
                out.mismatched.setdefault(pkg.name, []).append(
                    Evidence("file", rel, "digest", hashlib.sha256(data).hexdigest(), rel, None,
                             hashlib.sha256(data).hexdigest(), f"apk-db Z:{recorded}"))
    return out
