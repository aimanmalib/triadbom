"""ELF evidence with pyelftools: SONAME and NEEDED from the dynamic segment.

OpenWrt strips section headers with ``sstrip``, so the dynamic *segment* is read rather than the
``.dynamic`` section. Files are parsed, never executed.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path

from elftools.common.exceptions import ELFError
from elftools.elf.dynamic import DynamicSegment
from elftools.elf.elffile import ELFFile

from triadbom.rootfs import image_path, walk_files

ELF_MAGIC = b"\x7fELF"


@dataclass
class ElfInfo:
    path: str  # "/"-rooted image path
    sha256: str
    machine: str
    soname: str | None = None
    needed: list[str] = field(default_factory=list)


def is_elf(path: Path) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(4) == ELF_MAGIC
    except OSError:
        return False


def parse(path: Path, shown_as: str) -> ElfInfo | None:
    """Read SONAME/NEEDED; None for files pyelftools cannot parse."""
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    try:
        with open(path, "rb") as fh:
            elf = ELFFile(fh)
            info = ElfInfo(shown_as, digest, elf["e_machine"])
            for segment in elf.iter_segments():
                if isinstance(segment, DynamicSegment):
                    for tag in segment.iter_tags():
                        if tag.entry.d_tag == "DT_NEEDED":
                            info.needed.append(tag.needed)
                        elif tag.entry.d_tag == "DT_SONAME":
                            info.soname = tag.soname
                    break
            return info
    except (ELFError, ValueError, KeyError, IndexError, OSError, UnicodeDecodeError):
        return None


def scan(root: Path) -> list[ElfInfo]:
    """Every parseable ELF file in the root filesystem."""
    found = []
    for path in walk_files(root):
        if is_elf(path):
            info = parse(path, image_path(root, path))
            if info is not None:
                found.append(info)
    return found
