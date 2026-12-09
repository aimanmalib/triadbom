"""OpenWrt corpus: deterministic device selection from official ``profiles.json`` and a one-image-
at-a-time fetch, verify, unpack, delete loop (paper Sec. 5)."""

from __future__ import annotations

import json
import shutil
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Iterable

from triadbom.fetch import PoliteClient, cache_dir
from triadbom.unpack import unpack
from triadbom.unpack.openwrt import remove_tree

CORPUS_FILE = Path(__file__).resolve().parent.parent / "corpus" / "openwrt.json"


@dataclass(frozen=True)
class Target:
    release: str
    subtarget: str
    profile: str
    image: str
    image_type: str
    sha256: str
    size: int
    url: str
    bom_url: str
    profiles_url: str

    def to_dict(self) -> dict:
        return asdict(self)


def load_config(path: Path = CORPUS_FILE) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def subtarget_url(cfg: dict, release: str, subtarget: str) -> str:
    return f"{cfg['base_url']}/{release}/targets/{subtarget}"


def profiles_url(cfg: dict, release: str, subtarget: str) -> str:
    return f"{subtarget_url(cfg, release, subtarget)}/profiles.json"


def bom_url(cfg: dict, release: str, subtarget: str) -> str:
    target, sub = subtarget.split("/")
    return f"{subtarget_url(cfg, release, subtarget)}/openwrt-{release}-{target}-{sub}.bom.cdx.json"


def pick_image(profile: dict, preference: Iterable[dict]) -> dict | None:
    """First image matching the preference order (type + filesystem)."""
    images = profile.get("images", [])
    for want in preference:
        for img in images:
            if img.get("type") == want["type"] and img.get("filesystem") == want["filesystem"]:
                return img
    return None


def select_spread(ids: list[str], k: int) -> list[str]:
    """Sort ids and take min(n, k) evenly spaced ones (index floor(i*n/k)): deterministic and spread.

    A plain every-ceil(n/k)-th step undershoots k (29 ids -> 15 but 23 ids -> 12); see DECISIONS D6.
    """
    ordered = sorted(ids)
    n = len(ordered)
    if n <= k:
        return ordered
    return [ordered[(i * n) // k] for i in range(k)]


def plan_subtarget(cfg: dict, release: str, subtarget: str, profiles_doc: dict,
                   only: list[str] | None = None) -> list[Target]:
    """Targets for one sub-target. ``only`` pins profile ids (release-to-release comparison)."""
    profiles = profiles_doc.get("profiles", {})
    eligible = {pid: pick_image(p, cfg["image_preference"]) for pid, p in profiles.items()}
    eligible = {pid: img for pid, img in eligible.items() if img is not None and img.get("sha256")}
    chosen = [p for p in only if p in eligible] if only is not None else \
        select_spread(list(eligible), cfg["max_devices_per_subtarget"])
    base = subtarget_url(cfg, release, subtarget)
    return [Target(release, subtarget, pid, eligible[pid]["name"], eligible[pid]["type"],
                   eligible[pid]["sha256"], int(eligible[pid].get("size", 0)),
                   f"{base}/{eligible[pid]['name']}", bom_url(cfg, release, subtarget),
                   profiles_url(cfg, release, subtarget)) for pid in chosen]


def build_plan(cfg: dict, get_profiles: Callable[[str, str], dict | None]) -> dict:
    """Full corpus plan. ``get_profiles(release, subtarget)`` returns the parsed document or None."""
    primary: list[Target] = []
    missing: list[str] = []
    for sub in cfg["subtargets"]:
        doc = get_profiles(cfg["release"], sub)
        if doc is None:
            missing.append(sub)
            continue
        primary.extend(plan_subtarget(cfg, cfg["release"], sub, doc))
    comparison: list[Target] = []
    comp = cfg.get("comparison")
    if comp:
        doc = get_profiles(comp["release"], comp["subtarget"])
        pinned = [t.profile for t in primary if t.subtarget == comp["subtarget"]]
        if doc is not None:
            comparison = plan_subtarget(cfg, comp["release"], comp["subtarget"], doc, only=pinned)
    return {
        "release": cfg["release"],
        "subtargets": sorted({t.subtarget for t in primary}),
        "missing_subtargets": missing,
        "targets": [t.to_dict() for t in primary],
        "comparison": [t.to_dict() for t in comparison],
    }


def cached_profiles(client: PoliteClient, cfg: dict, meta: Path) -> Callable[[str, str], dict | None]:
    """Fetch each profiles.json once and keep it under ``meta``."""
    def get(release: str, subtarget: str) -> dict | None:
        path = meta / release / f"{subtarget.replace('/', '-')}.profiles.json"
        if not path.exists():
            try:
                raw = client.get_bytes(profiles_url(cfg, release, subtarget))
            except OSError:
                return None
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        return json.loads(path.read_text(encoding="utf-8"))
    return get


def free_gb(path: Path) -> float:
    return shutil.disk_usage(path).free / 1e9


def process(target: dict, client: PoliteClient, cfg: dict, work: Path,
            on_rootfs: Callable[[dict, object], None] | None = None,
            keep_rootfs: bool = False) -> dict:
    """Download, verify, unpack, hand the result to ``on_rootfs`` and delete the image (one at a time)."""
    work.mkdir(parents=True, exist_ok=True)
    if free_gb(work) < cfg["abort_below_free_disk_gb"]:
        raise RuntimeError(f"free disk below {cfg['abort_below_free_disk_gb']} GB; stopping")
    image = work / "images" / target["image"]
    unpack_dir = work / "unpacked" / target["release"] / target["subtarget"].replace("/", "-") / target["profile"]
    try:
        client.download(target["url"], image, target["sha256"])
        result = unpack(image, unpack_dir)
        if on_rootfs is not None:
            on_rootfs(target, result)
        return {"target": target, "unpack": result.to_dict()}
    finally:
        image.unlink(missing_ok=True)
        if not keep_rootfs:
            remove_tree(unpack_dir)


def default_work() -> Path:
    return cache_dir() / "work"
