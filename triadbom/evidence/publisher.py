"""The publisher's package index for one release and target: which package names and versions were published.

Two formats are read: the ``index.json`` that apk feeds publish next to ``packages.adb`` (``{"packages": {name:
version}}``) and the opkg ``Packages`` text index (``Package:`` / ``Version:`` records). Several feeds merge into
one index. The caller pins each file by SHA-256 (``corpus/openwrt-index.lock.json``); this module only parses.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class PublisherIndex:
    versions: dict[str, set[str]] = field(default_factory=dict)  # package name -> published versions
    sources: list[dict] = field(default_factory=list)  # {"file", "sha256", "packages"}

    def add(self, name: str, version: str) -> None:
        self.versions.setdefault(name, set()).add(version)

    def summary(self) -> dict:
        return {"packages": len(self.versions), "sources": self.sources}


def _key(version: str) -> tuple[tuple[int, ...], str, int]:
    """(upstream numbers before any '~', the '~' suffix, packaging release) of an OpenWrt version."""
    m = re.match(r"^(.*?)(?:-r(\d+))?$", version)
    upstream, release = m.group(1), int(m.group(2) or 0)
    head, _, tail = upstream.partition("~")
    return tuple(int(x) for x in re.findall(r"\d+", head)), tail, release


def newer(installed: str, published: str) -> bool | None:
    """True when ``installed`` is a later version than ``published``; None when the two cannot be ordered
    (same upstream numbers but different '~' commit suffixes, or no numbers at all)."""
    a, b = _key(installed), _key(published)
    if not a[0] or not b[0]:
        return None
    if a[0] != b[0]:
        return a[0] > b[0]
    if a[1] != b[1]:
        return None
    return a[2] > b[2]


def parse_index_json(data: bytes) -> dict[str, str]:
    doc = json.loads(data.decode("utf-8"))
    return {str(k): str(v) for k, v in (doc.get("packages") or {}).items()}


def parse_packages(data: bytes) -> dict[str, str]:
    """opkg ``Packages`` (optionally gzip): one record per blank-line separated block."""
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    out: dict[str, str] = {}
    for record in data.decode("utf-8", "replace").split("\n\n"):
        fields = {}
        for line in record.splitlines():
            key, sep, value = line.partition(":")
            if sep and not line[:1].isspace():
                fields[key.strip()] = value.strip()
        if fields.get("Package") and fields.get("Version"):
            out[fields["Package"]] = fields["Version"]
    return out


def parse(data: bytes) -> dict[str, str]:
    return parse_index_json(data) if data.lstrip()[:1] == b"{" else parse_packages(data)


def load(paths: list[Path]) -> PublisherIndex:
    index = PublisherIndex()
    for path in paths:
        data = path.read_bytes()
        found = parse(data)
        for name, version in found.items():
            index.add(name, version)
        index.sources.append({"file": path.name, "sha256": hashlib.sha256(data).hexdigest(), "packages": len(found)})
    return index
