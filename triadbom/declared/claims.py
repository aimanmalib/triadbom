"""Load declared documents and the OpenWrt device composition in ``profiles.json`` (PRD K5).

OpenWrt publishes two claims about a device image: the target-wide CycloneDX SBOM and the
per-device package list (``default_packages`` + ``device_packages``, a leading "-" removes one).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from triadbom.declared import cyclonedx
from triadbom.declared.cyclonedx import DeclaredComponent, DeclaredDoc


class UnsupportedDocument(ValueError):
    pass


def is_profiles(doc) -> bool:
    return isinstance(doc, dict) and isinstance(doc.get("profiles"), dict) and "target" in doc


def find_profile(doc: dict, image_sha256: str, image_name: str = "") -> str | None:
    """The profile whose published image hash equals the scanned image (fallback: file-name prefix)."""
    for pid, profile in doc["profiles"].items():
        if any(img.get("sha256") == image_sha256 for img in profile.get("images", [])):
            return pid
    for pid, profile in sorted(doc["profiles"].items()):
        prefix = profile.get("image_prefix")
        if prefix and image_name.startswith(prefix):
            return pid
    return None


def composition(doc: dict, profile_id: str) -> list[str]:
    """Package names the profile declares for the device image, in declaration order."""
    names: list[str] = []
    removed: set[str] = set()
    for name in list(doc.get("default_packages", [])) + list(doc["profiles"][profile_id].get("device_packages", [])):
        if name.startswith("-"):
            removed.add(name[1:])
        elif name not in names:
            names.append(name)
    return [n for n in names if n not in removed]


def parse_profiles(doc: dict, source_file: str, sha256: str, image_sha256: str, image_name: str) -> DeclaredDoc:
    profile_id = find_profile(doc, image_sha256, image_name)
    details = {"target": doc.get("target", ""), "release": doc.get("version_number", ""), "profile": profile_id}
    if profile_id is None:
        return DeclaredDoc("profiles", source_file, sha256, [], details=details)
    device = set(doc["profiles"][profile_id].get("device_packages", []))
    device_ptr = f"/profiles/{profile_id}/device_packages"
    components = [DeclaredComponent(name, "", device_ptr if name in device else "/default_packages", source_file)
                  for name in composition(doc, profile_id)]
    return DeclaredDoc("profiles", source_file, sha256, components, details=details)


def load(path: Path, image_sha256: str = "", image_name: str = "") -> DeclaredDoc:
    raw = Path(path).read_bytes()
    sha256 = hashlib.sha256(raw).hexdigest()
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise UnsupportedDocument(f"{path}: not JSON ({exc.msg})") from exc
    if cyclonedx.is_cyclonedx(doc):
        return cyclonedx.parse(doc, Path(path).name, sha256)
    if is_profiles(doc):
        return parse_profiles(doc, Path(path).name, sha256, image_sha256, image_name)
    raise UnsupportedDocument(f"{path}: neither CycloneDX JSON nor an OpenWrt profiles.json")
