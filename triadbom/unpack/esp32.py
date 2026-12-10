"""ESP32 application images (ESP-IDF format; ESPHome ``.ota.bin`` files are this format).

Layout: 24-byte ``esp_image_header_t`` (magic 0xE9), segment headers + data, a one-byte XOR
checksum padded to 16 bytes, an optional SHA-256 over everything before it, and an
``esp_app_desc_t`` (magic 0xABCD5432) at the start of the first segment.
"""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path

from triadbom import config
from triadbom.unpack import FORMAT_ESP32_APP, UnpackResult

HEADER = struct.Struct("<BBBBIB3sHBHH4sB")
SEGMENT = struct.Struct("<II")
APP_DESC = struct.Struct("<II8s32s32s16s16s32s32sHHB3s72s")
CHECKSUM_SEED = 0xEF


def _cfg() -> dict:
    return config.load("unpack")["esp32"]


def _cstr(raw: bytes) -> str:
    return raw.split(b"\0", 1)[0].decode("utf-8", "replace")


def _segments(data: bytes, count: int) -> list[dict] | None:
    pos, out = HEADER.size, []
    for index in range(count):
        if pos + SEGMENT.size > len(data):
            return None
        load_addr, length = SEGMENT.unpack_from(data, pos)
        start = pos + SEGMENT.size
        if start + length > len(data):
            return None
        out.append({"index": index, "load_addr": load_addr, "length": length, "file_offset": start})
        pos = start + length
    return out


def is_app_image(path: Path) -> bool:
    with open(path, "rb") as fh:
        head = fh.read(HEADER.size)
    if len(head) < HEADER.size or head[0] != _cfg()["image_magic"]:
        return False
    return 1 <= head[1] <= _cfg()["max_segments"]


def parse_app_desc(data: bytes, offset: int) -> dict | None:
    if offset + APP_DESC.size > len(data):
        return None
    f = APP_DESC.unpack_from(data, offset)
    if f[0] != _cfg()["app_desc_magic"]:
        return None
    return {
        "offset": offset,
        "secure_version": f[1],
        "version": _cstr(f[3]),
        "project_name": _cstr(f[4]),
        "time": _cstr(f[5]),
        "date": _cstr(f[6]),
        "idf_version": _cstr(f[7]),
        "app_elf_sha256": f[8].hex(),
    }


def find_app_desc(data: bytes, segments: list[dict]) -> dict | None:
    """The descriptor sits at the start of the first segment; fall back to a magic scan."""
    if segments:
        desc = parse_app_desc(data, segments[0]["file_offset"])
        if desc is not None:
            return desc
    magic = struct.pack("<I", _cfg()["app_desc_magic"])
    pos = data.find(magic)
    while pos != -1:
        desc = parse_app_desc(data, pos)
        if desc is not None:
            return desc
        pos = data.find(magic, pos + 1)
    return None


def esp8266_header(data: bytes) -> dict | None:
    """The ESP8266 layout (8-byte header, entry point in instruction RAM, segments that fit), else None."""
    cfg = config.load("unpack")["esp8266"]
    if len(data) < cfg["header_bytes"]:
        return None
    count, entry = data[1], struct.unpack_from("<I", data, 4)[0]
    if not any(lo <= entry < hi for lo, hi in cfg["entry_ranges"]):
        return None
    pos, segments = cfg["header_bytes"], []
    for _ in range(count):
        if pos + SEGMENT.size > len(data):
            return None
        load_addr, length = SEGMENT.unpack_from(data, pos)
        pos += SEGMENT.size + length
        if pos > len(data):
            return None
        segments.append({"load_addr": load_addr, "length": length})
    return {"entry_addr": entry, "segments": segments}


def parse(path: Path) -> UnpackResult:
    data = Path(path).read_bytes()
    legacy = esp8266_header(data)
    if legacy is not None:
        cfg = config.load("unpack")["esp8266"]
        return UnpackResult("", "", 0, cfg["format"], False, offset=0, details={"header": legacy}, reason=cfg["reason"])
    h = HEADER.unpack_from(data, 0)
    header = {
        "segment_count": h[1], "spi_mode": h[2], "spi_speed_size": h[3], "entry_addr": h[4],
        "chip_id": h[7], "chip": _cfg()["chip_ids"].get(str(h[7]), "unknown"),
        "min_chip_rev": h[8], "hash_appended": bool(h[12]),
    }
    segments = _segments(data, h[1])
    if segments is None:
        return UnpackResult("", "", 0, FORMAT_ESP32_APP, False, details={"header": header},
                            reason="esp32_segments_truncated")
    end = segments[-1]["file_offset"] + segments[-1]["length"]
    checksum_pos = end + (15 - end % 16)
    checksum = CHECKSUM_SEED
    for seg in segments:
        for byte in data[seg["file_offset"]:seg["file_offset"] + seg["length"]]:
            checksum ^= byte
    details = {
        "header": header,
        "segments": segments,
        "checksum_ok": checksum_pos < len(data) and data[checksum_pos] == checksum,
        "image_end": checksum_pos + 1,
        "app_desc": find_app_desc(data, segments),
    }
    if header["hash_appended"]:
        body_end = checksum_pos + 1
        stored = data[body_end:body_end + 32]
        details["sha256_ok"] = len(stored) == 32 and hashlib.sha256(data[:body_end]).digest() == stored
        details["image_end"] = body_end + 32
    return UnpackResult("", "", 0, FORMAT_ESP32_APP, True, offset=0, details=details)
