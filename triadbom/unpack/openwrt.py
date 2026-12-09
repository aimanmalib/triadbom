"""OpenWrt-style images: optional gzip wrapper plus a squashfs 4.0 root filesystem.

The squashfs is located by its superblock (magic ``hsqs`` at any offset), validated field by
field, and extracted with ``unsquashfs -o <offset>``; nothing inside the image is executed.
sysupgrade tarballs, TRX and combined disk images all embed the root filesystem uncompressed
at some offset, so one validated superblock scan covers every sub-target in the corpus.
"""

from __future__ import annotations

import mmap
import os
import shutil
import stat
import struct
import subprocess
import sys
import zlib
from dataclasses import dataclass
from pathlib import Path

from triadbom import config
from triadbom.unpack import FORMAT_SQUASHFS, UnpackResult

_SB = struct.Struct("<4sIIIIHHHHHHQQQQQQQQ")
GZIP_MAGIC = b"\x1f\x8b"


@dataclass(frozen=True)
class Superblock:
    offset: int
    inodes: int
    mod_time: int
    block_size: int
    compression: str
    bytes_used: int
    major: int
    minor: int


def _cfg() -> dict:
    return config.load("unpack")


def is_gzip(path: Path) -> bool:
    with open(path, "rb") as fh:
        return fh.read(2) == GZIP_MAGIC


def gunzip(src: Path, dst: Path) -> Path:
    """Decompress the first gzip member of ``src``; trailing metadata (OpenWrt appends some) is ignored."""
    limit = _cfg()["gzip"]["max_output_bytes"]
    decomp = zlib.decompressobj(wbits=31)
    written = 0
    with open(src, "rb") as fin, open(dst, "wb") as fout:
        while not decomp.eof and (chunk := fin.read(1 << 20)):
            out = decomp.decompress(chunk)
            written += len(out)
            if written > limit:
                raise ValueError(f"gzip output exceeds {limit} bytes")
            fout.write(out)
        fout.write(decomp.flush())
    return dst


def parse_superblock(buf: bytes | mmap.mmap, offset: int, total: int) -> Superblock | None:
    """Return a validated superblock at ``offset`` or ``None`` when the bytes are not one."""
    cfg = _cfg()["squashfs"]
    if offset + _SB.size > total:
        return None
    f = _SB.unpack_from(buf, offset)
    magic, inodes, mtime, bsize, _frags, comp, blog, _flags, _ids, major, minor = f[:11]
    root_inode, bytes_used, id_table, _xattr, inode_table, dir_table = f[11:17]
    if magic != cfg["magic"].encode() or (major, minor) != (cfg["major"], cfg["minor"]):
        return None
    if not cfg["min_block_size"] <= bsize <= cfg["max_block_size"] or bsize != 1 << blog:
        return None
    if bytes_used < _SB.size or offset + bytes_used > total or inodes == 0:
        return None
    if not (_SB.size <= inode_table <= dir_table < bytes_used and id_table < bytes_used):
        return None
    if (root_inode >> 16) > bytes_used:
        return None
    name = cfg["compression"].get(str(comp))
    if name is None:
        return None
    return Superblock(offset, inodes, mtime, bsize, name, bytes_used, major, minor)


def find_squashfs(path: Path) -> Superblock | None:
    """Scan for every ``hsqs`` magic; keep the largest valid filesystem (the root fs)."""
    magic = _cfg()["squashfs"]["magic"].encode()
    size = path.stat().st_size
    if size < _SB.size:
        return None
    best: Superblock | None = None
    with open(path, "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        pos = mm.find(magic)
        while pos != -1:
            sb = parse_superblock(mm, pos, size)
            if sb is not None and (best is None or sb.bytes_used > best.bytes_used):
                best = sb
            pos = mm.find(magic, pos + 1)
    return best


def extract(path: Path, sb: Superblock, dest: Path) -> UnpackResult:
    """Extract the filesystem with unsquashfs (4.5.1+ rejects ``..`` path traversal)."""
    cfg = _cfg()["squashfs"]
    remove_tree(dest)
    cmd = [cfg["unsquashfs"], "-no-xattrs", "-ignore-errors", "-quiet", "-no-progress",
           "-o", str(sb.offset), "-d", str(dest), str(path)]
    details = {"superblock": sb.__dict__.copy(), "tool": cfg["unsquashfs"]}
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                              timeout=cfg["unsquashfs_timeout_s"], check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return UnpackResult("", "", 0, FORMAT_SQUASHFS, False, offset=sb.offset, details=details,
                            reason=f"unsquashfs_failed: {type(exc).__name__}")
    details["unsquashfs_rc"] = proc.returncode
    details["unsquashfs_stderr"] = proc.stderr.strip().splitlines()[-5:]
    # rc 2 = non-fatal errors only (device nodes need root); rc 1 = fatal, e.g. corruption.
    if proc.returncode not in (0, 2) or not dest.is_dir():
        return UnpackResult("", "", 0, FORMAT_SQUASHFS, False, offset=sb.offset, details=details,
                            reason="unsquashfs_failed")
    return UnpackResult("", "", 0, FORMAT_SQUASHFS, True, rootfs=str(dest), offset=sb.offset,
                        details=details)


def remove_tree(path: Path) -> None:
    """Delete an extracted tree even when the image stored read-only directories."""
    def _fix(func, target, _exc):
        parent = os.path.dirname(target)
        for p in (parent, target):
            try:
                os.chmod(p, os.stat(p, follow_symlinks=False).st_mode | stat.S_IRWXU)
            except OSError:
                pass
        func(target)

    if os.path.lexists(path):
        if os.path.isdir(path) and not os.path.islink(path):
            key = "onexc" if sys.version_info >= (3, 12) else "onerror"
            shutil.rmtree(path, **{key: _fix})
        else:
            os.unlink(path)
