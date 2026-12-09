"""Version strings in binaries and other path-based facts (kernel version, firmware blobs).

Patterns and the files they apply to live in ``data/rules.json`` ("version_strings", "version_filenames").
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from triadbom.model import Evidence
from triadbom.rootfs import image_path, resolve, walk_files


def version_strings(root: Path, patterns: list[dict], max_bytes: int) -> list[Evidence]:
    """Search the configured files for version strings; one evidence item per (subject, file)."""
    found, seen = [], set()
    for spec in patterns:
        regex = re.compile(spec["pattern"].encode())
        for rel in spec["files"]:
            path = resolve(root, rel)
            if path is None or not path.is_file() or (spec["subject"], path) in seen:
                continue
            seen.add((spec["subject"], path))
            data = path.read_bytes()[:max_bytes]
            match = regex.search(data)
            if match:
                found.append(Evidence("string", spec["subject"], "version", match.group(1).decode("ascii", "replace"),
                                      image_path(root, path), match.start(), hashlib.sha256(data).hexdigest(),
                                      "version-string"))
    return found


def version_filenames(root: Path, patterns: list[dict]) -> list[Evidence]:
    """Versions carried by library file names (``libmbedcrypto.so.3.6.7``)."""
    found = []
    for spec in patterns:
        regex = re.compile(spec["pattern"])
        for rel in spec["dirs"]:
            base = root / rel
            if not base.is_dir() or base.is_symlink():
                continue
            for entry in sorted(base.iterdir()):
                match = regex.match(entry.name)
                if match and entry.is_file() and not entry.is_symlink():
                    found.append(Evidence("file", spec["subject"], "version", match.group(1), image_path(root, entry),
                                          None, None, "file-name"))
    return found


def kernel_versions(root: Path) -> list[Evidence]:
    """Kernel release from ``/lib/modules/<version>`` directory names."""
    modules = root / "lib" / "modules"
    if not modules.is_dir() or modules.is_symlink():
        return []
    return [Evidence("file", "kernel", "version", entry.name, image_path(root, entry), None, None, "modules-dir")
            for entry in sorted(modules.iterdir()) if entry.is_dir() and not entry.is_symlink()]


def firmware_blobs(root: Path, dirs: list[str]) -> list[Evidence]:
    """Files under the firmware directories (``/lib/firmware`` on OpenWrt)."""
    found = []
    for rel in dirs:
        base = root / rel
        if not base.is_dir() or base.is_symlink():
            continue
        for path in walk_files(base):
            data = path.read_bytes()
            found.append(Evidence("firmware", path.name, "file", len(data), image_path(root, path), None,
                                  hashlib.sha256(data).hexdigest(), "firmware-dir"))
    return found


def binary_patterns(data: bytes, specs: list[dict], shown_as: str, sha256: str) -> list[Evidence]:
    """First match of each configured pattern in a monolithic binary (ESP32 app image); one item per spec."""
    found = []
    for spec in specs:
        match = re.search(spec["pattern"].encode(), data)
        if match:
            value = match.group(spec.get("group", 1)).decode("utf-8", "replace")
            ev = Evidence("string", spec["subject"], spec["attribute"], value, shown_as, match.start(), sha256,
                          "binary-pattern")
            found.append(ev)
    return found


def contains_any(data: bytes, needles: list[str], shown_as: str, sha256: str, subject: str) -> Evidence | None:
    """Evidence for the first of ``needles`` present in ``data`` (a runtime's own strings)."""
    for needle in needles:
        pos = data.find(needle.encode())
        if pos != -1:
            return Evidence("string", subject, "present", needle, shown_as, pos, sha256, "binary-string")
    return None
