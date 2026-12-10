"""MicroPython ROMFS images (``romfs0.img``; OpenMV ships its built-in models in one).

Layout (MicroPython ``extmod/vfs_rom.c``): a sequence of records, each ``kind`` + ``length`` as
big-endian base-128 varints followed by ``length`` payload bytes. The image starts with the
filesystem record (kind 0x14A6B1). Directory and file records carry a name (length-prefixed) and
then nested records; a file's bytes are in a verbatim-data record. Names are checked before
anything is written: absolute paths, ``..`` and separators inside a name are refused.
"""

from __future__ import annotations

import shutil
from pathlib import Path

from triadbom import config
from triadbom.unpack import UnpackResult

FORMAT_ROMFS = "micropython-romfs"


def _cfg() -> dict:
    return config.load("unpack")["romfs"]


class RomfsError(ValueError):
    pass


def _varint(data: bytes, pos: int, end: int) -> tuple[int, int]:
    value = 0
    while True:
        if pos >= end:
            raise RomfsError("truncated varint")
        byte = data[pos]
        pos += 1
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            return value, pos


def _records(data: bytes, pos: int, end: int):
    while pos < end:
        kind, pos = _varint(data, pos, end)
        length, pos = _varint(data, pos, end)
        if pos + length > end:
            raise RomfsError("record runs past its parent")
        yield kind, pos, pos + length
        pos += length


def _name(data: bytes, pos: int, end: int) -> tuple[str, int]:
    size, pos = _varint(data, pos, end)
    if pos + size > end:
        raise RomfsError("name runs past its record")
    name = data[pos:pos + size].decode("utf-8", "strict")
    if not name or name in (".", "..") or "/" in name or "\\" in name or "\0" in name:
        raise RomfsError(f"unsafe name {name!r}")
    return name, pos + size


def is_romfs(path: Path) -> bool:
    with open(path, "rb") as fh:
        head = fh.read(8)
    try:
        kind, _ = _varint(head, 0, len(head))
    except RomfsError:
        return False
    return kind == _cfg()["filesystem_kind"]


def _walk(data: bytes, pos: int, end: int, rel: Path, out: dict, kinds: dict, depth: int) -> None:
    if depth > _cfg()["max_depth"]:
        raise RomfsError("directory nesting too deep")
    for kind, start, stop in _records(data, pos, end):
        if kind in (kinds["directory"], kinds["file"]):
            name, body = _name(data, start, stop)
            if kind == kinds["directory"]:
                _walk(data, body, stop, rel / name, out, kinds, depth + 1)
                continue
            chunks = [data[a:b] for k, a, b in _records(data, body, stop) if k == kinds["verbatim"]]
            if any(k == kinds["pointer"] for k, _, _ in _records(data, body, stop)):
                raise RomfsError("data pointers outside the image are not supported")
            out[str(rel / name)] = b"".join(chunks)


def files(path: Path) -> dict[str, bytes]:
    """Relative path -> bytes for every file in the image."""
    data = Path(path).read_bytes()
    kinds = _cfg()["kinds"]
    kind, pos = _varint(data, 0, len(data))
    length, pos = _varint(data, pos, len(data))
    if kind != _cfg()["filesystem_kind"] or pos + length > len(data):
        raise RomfsError("not a ROMFS image")
    out: dict[str, bytes] = {}
    _walk(data, pos, pos + length, Path(), out, kinds, 0)
    return out


def extract(path: Path, dest: Path) -> UnpackResult:
    try:
        found = files(path)
    except (RomfsError, UnicodeDecodeError) as exc:
        return UnpackResult("", "", 0, FORMAT_ROMFS, False, details={"error": str(exc)}, reason="romfs_malformed")
    root = Path(dest).resolve()
    shutil.rmtree(root, ignore_errors=True)
    for rel, blob in found.items():
        target = (root / rel).resolve()
        if root not in target.parents:
            raise RomfsError(f"path escapes the root: {rel}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(blob)
    return UnpackResult("", "", 0, FORMAT_ROMFS, True, rootfs=str(root), offset=0,
                        details={"files": len(found), "bytes": sum(len(b) for b in found.values())})
