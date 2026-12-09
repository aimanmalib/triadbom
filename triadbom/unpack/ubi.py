"""UBI images (NAND devices): reassemble logical volumes from physical erase blocks.

A squashfs stored in UBI is split across erase blocks with UBI headers between the pieces, so a
plain superblock scan finds a valid-looking superblock that cannot be read. This module locates
the erase-counter headers (``UBI#``), reads each volume-ID header (``UBI!``), orders logical
blocks by number and writes each volume to a file. Big-endian layout per the Linux UBI headers.
"""

from __future__ import annotations

import mmap
import struct
from dataclasses import dataclass
from pathlib import Path

from triadbom import config

EC_HDR = struct.Struct(">4sB3xQIII32xI")
VID_HDR = struct.Struct(">4sBBBBII4xIIII4xQ12xI")
VTBL_REC = struct.Struct(">IIIBBH128sB23xI")


@dataclass(frozen=True)
class UbiLayout:
    start: int
    peb_size: int
    vid_offset: int
    data_offset: int
    pebs: int


def _cfg() -> dict:
    return config.load("unpack")["ubi"]


def _ec(buf, pos: int, total: int) -> tuple[int, int] | None:
    if pos + EC_HDR.size > total:
        return None
    magic, version, _ec, vid_off, data_off, _seq, _crc = EC_HDR.unpack_from(buf, pos)
    if magic != _cfg()["ec_magic"].encode() or version != 1 or not 0 < vid_off < data_off:
        return None
    return vid_off, data_off


def find_layout(path: Path) -> UbiLayout | None:
    """First valid EC header and the erase-block size (gap to the next valid EC header)."""
    magic = _cfg()["ec_magic"].encode()
    total = path.stat().st_size
    if total < EC_HDR.size:
        return None
    with open(path, "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        start = mm.find(magic)
        while start != -1 and _ec(mm, start, total) is None:
            start = mm.find(magic, start + 1)
        if start == -1:
            return None
        vid_off, data_off = _ec(mm, start, total)
        nxt = mm.find(magic, start + data_off)
        while nxt != -1 and _ec(mm, nxt, total) is None:
            nxt = mm.find(magic, nxt + 1)
    if nxt == -1:
        return None
    peb = nxt - start
    if peb <= data_off:
        return None
    return UbiLayout(start, peb, vid_off, data_off, (total - start) // peb)


def _cstr(raw: bytes, length: int) -> str:
    return raw[:length].decode("utf-8", "replace")


def reassemble(path: Path, layout: UbiLayout, outdir: Path) -> dict[str, Path]:
    """Write every user volume to ``outdir/<name>.vol``; return name -> path."""
    cfg = _cfg()
    vid_magic, layout_id = cfg["vid_magic"].encode(), cfg["layout_volume_id"]
    blocks: dict[int, dict[int, tuple[int, int]]] = {}
    names: dict[int, str] = {}
    leb_size = layout.peb_size - layout.data_offset
    total = path.stat().st_size
    with open(path, "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        for i in range(layout.pebs):
            base = layout.start + i * layout.peb_size
            if _ec(mm, base, total) is None or base + layout.vid_offset + VID_HDR.size > total:
                continue
            vid = VID_HDR.unpack_from(mm, base + layout.vid_offset)
            if vid[0] != vid_magic:
                continue
            vol_id, lnum, data_pad = vid[5], vid[6], vid[9]
            size = leb_size - data_pad
            blocks.setdefault(vol_id, {})[lnum] = (base + layout.data_offset, size)
        for lnum, (off, _size) in sorted(blocks.get(layout_id, {}).items())[:1]:
            rec_size = cfg["vtbl_record_size"]
            for idx in range(leb_size // rec_size):
                rec = VTBL_REC.unpack_from(mm, off + idx * rec_size)
                if rec[0] and rec[5]:
                    names[idx] = _cstr(rec[6], rec[5])
        outdir.mkdir(parents=True, exist_ok=True)
        out: dict[str, Path] = {}
        for vol_id, lebs in sorted(blocks.items()):
            if vol_id == layout_id:
                continue
            name = names.get(vol_id, f"vol{vol_id}")
            dest = outdir / f"{''.join(c if c.isalnum() or c in '-_' else '_' for c in name)}.vol"
            written = 0
            with open(dest, "wb") as fout:
                for lnum in range(max(lebs) + 1):
                    off, size = lebs.get(lnum, (None, leb_size))
                    chunk = mm[off:off + size] if off is not None else b"\xff" * size
                    written += len(chunk)
                    if written > cfg["max_volume_bytes"]:
                        raise ValueError("UBI volume exceeds configured size limit")
                    fout.write(chunk)
            out[name] = dest
    return out


def rootfs_volume(volumes: dict[str, Path]) -> Path | None:
    for name in _cfg()["rootfs_volume_names"]:
        if name in volumes:
            return volumes[name]
    if not volumes:
        return None
    return max(volumes.values(), key=lambda p: p.stat().st_size)
