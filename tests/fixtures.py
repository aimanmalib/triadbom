"""Small synthetic firmware fixtures built at test time (no real firmware, no network)."""

from __future__ import annotations

import hashlib
import random
import struct
import subprocess
from pathlib import Path

from triadbom.unpack import esp32, ubi


def make_rootfs(root: Path, extra_bytes: int = 0) -> Path:
    (root / "etc").mkdir(parents=True)
    (root / "usr" / "lib").mkdir(parents=True)
    (root / "etc" / "openwrt_release").write_text("DISTRIB_RELEASE='0.0-test'\n")
    (root / "usr" / "lib" / "os-release").write_text("NAME=TestWrt\n")
    (root / "etc" / "os-release").symlink_to("../usr/lib/os-release")
    if extra_bytes:
        rng = random.Random(7)  # incompressible payload so the filesystem spans several blocks
        (root / "blob.bin").write_bytes(bytes(rng.getrandbits(8) for _ in range(extra_bytes)))
    return root


def make_squashfs(tmp: Path, extra_bytes: int = 0) -> bytes:
    src = make_rootfs(tmp / "src", extra_bytes)
    out = tmp / "fs.sqsh"
    subprocess.run(["mksquashfs", str(src), str(out), "-noappend", "-all-root", "-quiet",
                    "-no-progress", "-b", "4096"], check=True, capture_output=True)
    return out.read_bytes()


def wrap_with_junk(fs: bytes) -> tuple[bytes, int]:
    """Prefix a fake header plus a decoy 'hsqs' that is not a valid superblock."""
    prefix = b"\x27\x05\x19\x56" + b"\0" * 60 + b"hsqs" + b"\x01" * 92 + b"K" * 4000
    prefix += b"\0" * (-len(prefix) % 4096)
    return prefix + fs + b"\xde\xad" * 300, len(prefix)


def make_esp32(app_version: str = "26.11.0", project: str = "home-assistant-voice",
               payload: bytes | None = None, elf_sha256: bytes = bytes(range(32))) -> bytes:
    desc = esp32.APP_DESC.pack(0xABCD5432, 0, b"", app_version.encode(), project.encode(),
                               b"12:00:00", b"Dec  1 2026", b"v5.3.2", elf_sha256,
                               0, 0, 16, b"", b"")
    seg0 = desc + b"\x11" * 100
    seg1 = b"TFL3-like payload " * 8 if payload is None else payload
    body = esp32.HEADER.pack(0xE9, 2, 2, 0x2F, 0x40370000, 0xEE, b"\0\0\0", 9, 0, 0, 0xFFFF,
                             b"\0" * 4, 1)
    checksum = esp32.CHECKSUM_SEED
    for seg, addr in ((seg0, 0x3C000020), (seg1, 0x40370000)):
        body += esp32.SEGMENT.pack(addr, len(seg)) + seg
        for byte in seg:
            checksum ^= byte
    body += b"\0" * (15 - len(body) % 16) + bytes([checksum])
    return body + hashlib.sha256(body).digest()


def make_ubi(fs: bytes, peb: int = 4096, vid_off: int = 512, data_off: int = 1024,
             volume: str = "rootfs") -> bytes:
    """Minimal UBI image: layout volume + one volume carrying ``fs``, LEBs 1..n stored in reverse order."""
    leb = peb - data_off

    def block(vol_id: int, lnum: int, data: bytes) -> bytes:
        ec = ubi.EC_HDR.pack(b"UBI#", 1, 0, vid_off, data_off, 1, 0)
        vid = ubi.VID_HDR.pack(b"UBI!", 1, 1, 0, 0, vol_id, lnum, 0, 0, 0, 0, 1, 0)
        raw = ec.ljust(vid_off, b"\xff") + vid
        return raw.ljust(data_off, b"\xff") + data.ljust(leb, b"\xff")

    rec = ubi.VTBL_REC.pack(100, 1, 0, 1, 0, len(volume), volume.encode(), 0, 0)
    vtbl = rec + ubi.VTBL_REC.pack(0, 0, 0, 0, 0, 0, b"", 0, 0) * (leb // ubi.VTBL_REC.size - 1)
    pieces = [fs[i:i + leb] for i in range(0, len(fs), leb)]
    blocks = [block(0x7FFFEFFF, 0, vtbl)]
    order = [0] + list(range(len(pieces) - 1, 0, -1))  # lnum 0 first, the rest reversed
    blocks += [block(0, lnum, pieces[lnum]) for lnum in order]
    return b"\0" * 64 + b"".join(blocks)
