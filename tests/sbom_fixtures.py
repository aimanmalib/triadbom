"""Synthetic root filesystems, package databases, ELF files and BOMs for the SBOM-layer tests."""

from __future__ import annotations

import json
import struct
from pathlib import Path


def make_elf(needed: list[str], soname: str | None = None) -> bytes:
    """A minimal ELF64 shared object with a PT_DYNAMIC segment and no section headers (like sstrip)."""
    strtab = b"\0"
    offsets = {}
    for name in needed + ([soname] if soname else []):
        offsets[name] = len(strtab)
        strtab += name.encode() + b"\0"
    ehsize, phentsize = 64, 56
    phoff = ehsize
    str_off = phoff + 2 * phentsize
    dyn_off = str_off + len(strtab) + (-(str_off + len(strtab)) % 8)
    entries = [(1, offsets[n]) for n in needed]  # DT_NEEDED
    if soname:
        entries.append((14, offsets[soname]))  # DT_SONAME
    entries += [(5, str_off), (10, len(strtab)), (0, 0)]  # DT_STRTAB, DT_STRSZ, DT_NULL
    dynamic = b"".join(struct.pack("<qQ", tag, val) for tag, val in entries)
    size = dyn_off + len(dynamic)
    header = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
    header += struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, phoff, 0, 0, ehsize, phentsize, 2, 64, 0, 0)
    load = struct.pack("<IIQQQQQQ", 1, 4, 0, 0, 0, size, size, 0x1000)
    dyn = struct.pack("<IIQQQQQQ", 2, 6, dyn_off, dyn_off, dyn_off, len(dynamic), len(dynamic), 8)
    body = header + load + dyn + strtab
    return body + b"\0" * (dyn_off - len(body)) + dynamic


def apk_record(name: str, version: str, files: list[str], origin: str = "", license: str = "",
               provides: str = "", depends: str = "") -> str:
    lines = [f"P:{name}", f"V:{version}", f"L:{license}"]
    if origin:
        lines.append(f"o:{origin}")
    if depends:
        lines.append(f"D:{depends}")
    if provides:
        lines.append(f"p:{provides}")
    current = None
    for path in files:
        directory, _, base = path.strip("/").rpartition("/")
        if directory != current:
            lines.append(f"F:{directory}")
            current = directory
        lines.append(f"R:{base}")
    return "\n".join(lines) + "\n"


# name, version, files, origin, licence, provides, depends
PACKAGES = [
    ("busybox", "1.37.0-r6", ["/bin/busybox"], "feeds/base/utils/busybox", "GPL-2.0-only", "busybox-any", "libc libfoo"),
    ("libc", "1.2.5-r4", ["/lib/libc.so"], "feeds/base/libs/toolchain", "MIT", "libc-any", ""),
    ("libfoo1", "2.0-r1", ["/usr/lib/libfoo.so.1.0"], "feeds/base/libs/foo-src", "MIT", "libfoo libfoo1-any", "libc"),
    ("jansson4", "2.14-r1", ["/usr/lib/libjansson.so.4"], "feeds/base/libs/jansson", "MIT", "jansson", "libc"),
    ("dnsmasq", "2.93-r1", ["/usr/sbin/dnsmasq"], "feeds/base/net/dnsmasq", "GPL-2.0", "", "libc"),
    ("kmod-x", "6.12.1-r1", ["/lib/modules/6.12.1/x.ko"], "feeds/base/kernel/linux", "GPL-2.0-only", "", ""),
    ("fw-blob", "20260101-r1", ["/lib/firmware/vendor/blob.bin"], "feeds/base/firmware/linux-firmware", "", "", ""),
]


def make_rootfs(root: Path, db: str = "apk") -> Path:
    """Root filesystem whose package database is apk, opkg or absent ("none")."""
    elfs = {"/bin/busybox": make_elf(["libc.so", "libfoo.so.1"]), "/lib/libc.so": make_elf([], "libc.so"),
            "/usr/lib/libfoo.so.1.0": make_elf(["libc.so"], "libfoo.so.1"),
            "/usr/lib/libjansson.so.4": make_elf(["libc.so"], "libjansson.so.4"),
            "/usr/sbin/dnsmasq": make_elf(["libc.so"]) + b"Simon Kelley\0\0\x002.93\0"}
    for path, data in elfs.items():
        (root / path.lstrip("/")).parent.mkdir(parents=True, exist_ok=True)
        (root / path.lstrip("/")).write_bytes(data)
    (root / "usr/lib/libfoo.so.1").symlink_to("/usr/lib/libfoo.so.1.0")  # absolute, as in OpenWrt
    (root / "lib/modules/6.12.1").mkdir(parents=True)
    (root / "lib/modules/6.12.1/x.ko").write_bytes(b"\0module")
    (root / "lib/firmware/vendor").mkdir(parents=True)
    (root / "lib/firmware/vendor/blob.bin").write_bytes(b"\x01\x02firmware")
    (root / "bin/stray").write_bytes(make_elf(["libc.so"]))  # an ELF no package owns
    if db == "apk":
        (root / "lib/apk/db").mkdir(parents=True)
        (root / "lib/apk/db/installed").write_text("\n".join(apk_record(*p) for p in PACKAGES))
    elif db == "opkg":
        info = root / "usr/lib/opkg/info"
        info.mkdir(parents=True)
        status = []
        for name, version, files, origin, lic, provides, depends in PACKAGES:
            status.append(f"Package: {name}\nVersion: {version}\nDepends: {', '.join(depends.split())}\n"
                          f"Status: install ok installed\n")
            (info / f"{name}.control").write_text(
                f"Package: {name}\nVersion: {version}\nSource: {origin}\nLicense: {lic}\n"
                f"Provides: {', '.join(provides.split())}\nDescription: test\n continuation line\n")
            (info / f"{name}.list").write_text("\n".join(files) + "\n")
        (root / "usr/lib/opkg/status").write_text("\n".join(status))
    return root


def component(name: str, version: str = "", licenses: list[str] | None = None, **extra) -> dict:
    entry = {"type": "application", "name": name, "version": version, **extra}
    if licenses is not None:
        entry["licenses"] = [{"license": {"name": lic}} for lic in licenses]
    return entry


def make_bom(path: Path, components: list[dict], dependencies: list[dict] | None = None) -> Path:
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.4", "version": 1, "components": components}
    if dependencies is not None:
        doc["dependencies"] = dependencies
    path.write_text(json.dumps(doc))
    return path


def default_bom(path: Path) -> Path:
    """Declares busybox (S3a), libfoo (ABI name), jansson (origin), libc (licence spelling), a phantom."""
    return make_bom(path, [
        component("busybox", "1.37.0", ["GPL-2.0-only"]),
        component("libc", "1.2.5", ["MIT"], purl="pkg:openwrt/libc@1.2.5"),
        component("libfoo", "2.0", ["BSD-3-Clause"]),
        component("jansson", "2.14", ["MIT"]),
        component("dnsmasq", "2.93", ["GPL-2.0-only"]),
        component("ghost", "1.0", ["MIT"]),
    ])


def make_profiles(path: Path, image_sha256: str) -> Path:
    doc = {"target": "test/generic", "version_number": "0.0", "default_packages": ["busybox", "libc", "dnsmasq", "-odhcpd"],
           "profiles": {"vendor_dev": {"device_packages": ["kmod-x", "fw-blob", "absent-pkg"], "image_prefix": "test-vendor_dev",
                                       "images": [{"sha256": image_sha256, "type": "sysupgrade"}]},
                        "other_dev": {"device_packages": [], "image_prefix": "test-other", "images": []}}}
    path.write_text(json.dumps(doc))
    return path
