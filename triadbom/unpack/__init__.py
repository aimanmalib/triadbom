"""Format-specific firmware unpackers (no generic carving: unknown formats are UNVERIFIABLE).

``unpack(image, workdir)`` detects the container and returns an :class:`UnpackResult` that later
evidence extractors consume. Detection order: gzip wrapper, ESP32 (or ESP8266) app image, MicroPython
ROMFS, squashfs anywhere in the file, otherwise an unknown blob with an entropy profile.
"""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

FORMAT_SQUASHFS = "squashfs"
FORMAT_ESP32_APP = "esp32-app"
FORMAT_UNKNOWN = "unknown"


@dataclass
class UnpackResult:
    image: str
    sha256: str
    size: int
    format: str
    verifiable: bool
    rootfs: str | None = None
    offset: int | None = None
    layers: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def sha256_file(path: Path, chunk: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while block := fh.read(chunk):
            digest.update(block)
    return digest.hexdigest()


def unpack(image: Path, workdir: Path) -> UnpackResult:
    """Unpack ``image`` into ``workdir`` (created if needed) and describe what was found."""
    from triadbom.unpack import blob, esp32, openwrt, romfs, ubi

    image = Path(image)
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    digest, size = sha256_file(image), image.stat().st_size
    layers: list[str] = []
    payload = image
    if openwrt.is_gzip(image):
        payload = openwrt.gunzip(image, workdir / "payload.bin")
        layers.append("gzip")

    layout = None if esp32.is_app_image(payload) else ubi.find_layout(payload)
    if esp32.is_app_image(payload):
        result = esp32.parse(payload)
    elif romfs.is_romfs(payload):
        result = romfs.extract(payload, workdir / "rootfs")
    elif layout is not None:
        result = _unpack_ubi(payload, layout, workdir)
    else:
        found = openwrt.find_squashfs(payload)
        if found is not None:
            result = openwrt.extract(payload, found, workdir / "rootfs")
        else:
            result = blob.describe(payload)
    result.image, result.sha256, result.size = str(image), digest, size
    result.layers = layers + result.layers
    if payload != image:
        payload.unlink(missing_ok=True)
    return result


def _unpack_ubi(payload: Path, layout, workdir: Path) -> UnpackResult:
    from triadbom.unpack import openwrt, ubi

    voldir = workdir / "ubi"
    try:
        volumes = ubi.reassemble(payload, layout, voldir)
        rootvol = ubi.rootfs_volume(volumes)
        details = {"ubi": {"peb_size": layout.peb_size, "start": layout.start, "pebs": layout.pebs,
                           "volumes": sorted(volumes)}}
        found = openwrt.find_squashfs(rootvol) if rootvol is not None else None
        if found is None:
            return UnpackResult("", "", 0, FORMAT_UNKNOWN, False, layers=["ubi"], details=details,
                                reason="ubi_without_squashfs")
        result = openwrt.extract(rootvol, found, workdir / "rootfs")
        result.layers = ["ubi"]
        result.details.update(details)
        result.details["ubi"]["rootfs_volume"] = rootvol.stem
        return result
    finally:
        openwrt.remove_tree(voldir)
