"""Installed-package databases: apk (``/lib/apk/db/installed``) and opkg (``/usr/lib/opkg``)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path

from triadbom.model import Evidence

APK_DB = "lib/apk/db/installed"
OPKG_STATUS = "usr/lib/opkg/status"
OPKG_INFO = "usr/lib/opkg/info"


@dataclass
class Package:
    name: str
    version: str
    origin: str = ""  # source package path (apk "o:", opkg "Source:")
    license: str = ""
    provides: list[str] = field(default_factory=list)
    depends: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)  # "/"-rooted paths
    digests: dict[str, str] = field(default_factory=dict)  # "/"-rooted path -> apk "Z:" checksum ("Q1...")
    abi_version: str = ""
    cpe: str = ""
    db_path: str = ""
    offset: int = 0
    db_sha256: str = ""
    method: str = ""

    @property
    def origin_name(self) -> str:
        return self.origin.rstrip("/").rsplit("/", 1)[-1] if self.origin else ""

    def evidence(self, attribute: str, value) -> Evidence:
        return Evidence("package", self.name, attribute, value, self.db_path, self.offset,
                        self.db_sha256, self.method)


@dataclass
class PackageDb:
    kind: str  # apk | opkg | none
    path: str
    packages: dict[str, Package]
    sha256: str = ""

    @property
    def present(self) -> bool:
        return self.kind != "none"

    def absence(self, name: str) -> Evidence:
        """Evidence that ``name`` has no record in the package database."""
        return Evidence("package", name, "installed", False, self.path, None, self.sha256, f"{self.kind}-db")

    def closure(self, roots: list[str]) -> set[str]:
        """Installed packages reachable from ``roots`` through declared dependencies."""
        index, seen, todo = self.provider_index(), set(), list(roots)
        while todo:
            name = index.get(todo.pop())
            if name and name not in seen:
                seen.add(name)
                todo.extend(self.packages[name].depends)
        return seen

    def owners(self) -> dict[str, str]:
        """Image path -> owning package name."""
        return {f: p.name for p in self.packages.values() for f in p.files}

    def provider_index(self) -> dict[str, str]:
        """Package name or provided name -> installed package name."""
        index = {}
        for pkg in self.packages.values():
            for alias in pkg.provides:
                index.setdefault(alias, pkg.name)
        for pkg in self.packages.values():
            index[pkg.name] = pkg.name
        return index


def _dep_names(raw: str, sep: str) -> list[str]:
    names = []
    for item in raw.replace("|", sep).split(sep):
        item = item.strip()
        for op in ("=", "<", ">", "~", " ", "("):
            item = item.split(op, 1)[0]
        if item:
            names.append(item)
    return names


def parse_apk(data: bytes, db_path: str = "/" + APK_DB) -> dict[str, Package]:
    """Parse an apk v2 installed database (blank-line separated ``X:value`` records)."""
    digest = hashlib.sha256(data).hexdigest()
    packages: dict[str, Package] = {}
    offset = 0
    for record in data.split(b"\n\n"):
        start = offset
        offset += len(record) + 2
        pkg = Package("", "", db_path=db_path, offset=start, db_sha256=digest, method="apk-db")
        directory, last = "", ""
        for line in record.decode("utf-8", "replace").splitlines():
            key, _, value = line.partition(":")
            if key == "P":
                pkg.name = value
            elif key == "V":
                pkg.version = value
            elif key == "o":
                pkg.origin = value
            elif key == "L":
                pkg.license = value
            elif key == "p":
                pkg.provides = _dep_names(value, " ")
            elif key == "D":
                pkg.depends = _dep_names(value, " ")
            elif key == "F":
                directory, last = value, ""
            elif key == "R":
                last = "/" + (f"{directory}/{value}" if directory else value)
                pkg.files.append(last)
            elif key == "Z" and last:
                pkg.digests[last] = value
        if pkg.name:
            packages[pkg.name] = pkg
    return packages


def _control_fields(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    key = None
    for line in text.splitlines():
        if line[:1] in (" ", "\t") and key:
            continue  # continuation (description); not needed
        key, sep, value = line.partition(":")
        if sep:
            fields.setdefault(key.strip(), value.strip())
    return fields


def parse_opkg(root: Path) -> dict[str, Package]:
    """Parse ``usr/lib/opkg/status`` and enrich each package from ``info/<name>.control`` and ``.list``."""
    status_path = root / OPKG_STATUS
    data = status_path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    packages: dict[str, Package] = {}
    offset = 0
    for record in data.split(b"\n\n"):
        start = offset
        offset += len(record) + 2
        fields = _control_fields(record.decode("utf-8", "replace"))
        name = fields.get("Package")
        if not name or "installed" not in fields.get("Status", "installed"):
            continue
        control = root / OPKG_INFO / f"{name}.control"
        if control.is_file() and not control.is_symlink():
            fields = {**_control_fields(control.read_text("utf-8", "replace")), **fields}
        files = []
        listing = root / OPKG_INFO / f"{name}.list"
        if listing.is_file() and not listing.is_symlink():
            files = [line.strip() for line in listing.read_text("utf-8", "replace").splitlines() if line.strip()]
        packages[name] = Package(
            name, fields.get("Version", ""), fields.get("Source", ""), fields.get("License", ""),
            _dep_names(fields.get("Provides", ""), ","), _dep_names(fields.get("Depends", ""), ","),
            files, fields.get("ABIVersion", ""), fields.get("CPE-ID", ""), "/" + OPKG_STATUS, start,
            digest, "opkg-status")
    return packages


def read(root: Path) -> PackageDb:
    """Find and parse the package database of an unpacked root filesystem."""
    apk = root / APK_DB
    if apk.is_file() and not apk.is_symlink():
        data = apk.read_bytes()
        return PackageDb("apk", "/" + APK_DB, parse_apk(data), hashlib.sha256(data).hexdigest())
    status = root / OPKG_STATUS
    if status.is_file() and not status.is_symlink():
        return PackageDb("opkg", "/" + OPKG_STATUS, parse_opkg(root), hashlib.sha256(status.read_bytes()).hexdigest())
    return PackageDb("none", "", {})
