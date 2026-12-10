"""IoT domain corpus (RQ5): lock, fetch, scan and summarise firmware from device classes beyond routers.

Every image comes from a GitHub release of the project or vendor. The lock records the artefact's
SHA-256 (GitHub's asset digest when it publishes one, otherwise the digest of the first download,
marked as such), the SHA-256 of the archive member that is scanned, and which release assets look
like a published SBOM, CBOM or AI-BOM. Archive members are read with ``zipfile``/``tarfile`` into
memory and written to one known file name; nothing in an image is executed.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import tarfile
import time
import zipfile
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable

from triadbom import config
from triadbom import scan as scan_mod
from triadbom.evidence import models, strings
from triadbom.fetch import FetchError, cache_dir

ROOT = Path(__file__).resolve().parent.parent
CORPUS_FILE = ROOT / "corpus" / "domains.json"
LOCK_FILE = ROOT / "corpus" / "domains.lock.json"
LOCK_SCHEMA = "triadbom.domains-lock/1"
RESULT_SCHEMA = "triadbom.rq5-domains/1"
UNPACKED, UNVERIFIABLE = "UNPACKED", "UNVERIFIABLE"


def load_config(path: Path = CORPUS_FILE) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_member(archive: Path, kind: str | None, member: str | None) -> bytes:
    """The bytes of ``member`` inside ``archive`` (or the artefact itself when there is no archive)."""
    if not kind:
        return Path(archive).read_bytes()
    if kind == "zip":
        with zipfile.ZipFile(archive) as zf:
            return zf.read(member)
    if kind == "tar.gz":
        with tarfile.open(archive, "r:gz") as tf:
            info = tf.getmember(member)
            if not info.isfile():
                raise FetchError(f"{member} is not a regular file")
            fh = tf.extractfile(info)
            return fh.read() if fh is not None else b""
    raise FetchError(f"unsupported archive kind {kind}")


def _asset(release: dict, name: str) -> dict:
    for a in release.get("assets", []):
        if a.get("name") == name:
            return a
    raise FetchError(f"release has no asset {name}")


def _artefact_name(entry: dict) -> str:
    return f"{entry['repo'].replace('/', '__')}__{entry['tag']}__{entry['asset']}"


def build_lock(client, cfg: dict, work: Path) -> dict:
    """Query each release, download each artefact once (verified against GitHub's digest when there is
    one), hash the scanned member and record BOM-like release assets."""
    pattern = re.compile(cfg["published_bom_pattern"])
    releases: dict[tuple[str, str], dict] = {}
    rows = []
    for entry in cfg["images"]:
        key = (entry["repo"], entry["tag"])
        if key not in releases:
            releases[key] = json.loads(client.get_bytes(cfg["api_release"].format(repo=entry["repo"], tag=entry["tag"])))
        release = releases[key]
        asset = _asset(release, entry["asset"])
        url = cfg["asset_url"].format(repo=entry["repo"], tag=entry["tag"], name=entry["asset"])
        digest = (asset.get("digest") or "").removeprefix("sha256:") or None
        dest = Path(work) / _artefact_name(entry)
        if not (dest.is_file() and digest and sha256(dest.read_bytes()) == digest):
            if digest:
                client.download(url, dest, digest)
            else:
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(client.get_bytes(url))
        data_sha = sha256(dest.read_bytes())
        member = read_member(dest, entry.get("archive"), entry.get("member"))
        names = sorted(a.get("name", "") for a in release.get("assets", []))
        rows.append({
            "id": entry["id"],
            "artefact": {"name": entry["asset"], "url": url, "sha256": data_sha, "size": dest.stat().st_size,
                         "sha256_source": "github-asset-digest" if digest else "first-download"},
            "member": {"name": entry.get("member") or entry["asset"], "sha256": sha256(member), "size": len(member)},
            "release": {"repo": entry["repo"], "tag": entry["tag"], "published_at": release.get("published_at"),
                        "assets": len(names), "published_boms": [n for n in names if pattern.search(n)]},
        })
    return {"schema": LOCK_SCHEMA, "images": rows}


def fetch_member(entry: dict, locked: dict, client, work: Path) -> Path:
    """Download the artefact (verified) unless a verified copy is cached; write the member and verify it."""
    art = locked["artefact"]
    dest = Path(work) / _artefact_name(entry)
    if not (dest.is_file() and sha256(dest.read_bytes()) == art["sha256"]):
        client.download(art["url"], dest, art["sha256"])
    data = read_member(dest, entry.get("archive"), entry.get("member"))
    if sha256(data) != locked["member"]["sha256"]:
        raise FetchError(f"member sha256 mismatch for {entry['id']}")
    out = Path(work) / "members" / entry["id"] / Path(locked["member"]["name"]).name
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(data)
    return out


def byte_evidence(path: Path, cfg: dict) -> dict[str, Any]:
    """What can be read from the raw bytes whatever the container: ML runtime strings and TFLite flatbuffers."""
    data = Path(path).read_bytes()
    rt = cfg["ai"]["runtime"]
    runtime = strings.contains_any(data, rt["binary_strings"], "/" + Path(path).name, sha256(data), rt["name"])
    found = models.embedded_tflite(data, cfg["ai"], "/" + Path(path).name)
    return {"ml_runtime": asdict(runtime) if runtime is not None else None, "tflite_by_signature": len(found)}


def row(entry: dict, locked: dict, report: dict) -> dict[str, Any]:
    """One ``results/rq5_domains.json`` row, read from the stored scan report alone (re-derivable offline)."""
    ev, image, raw = report["evidence"], report["image"], report["byte_evidence"]
    desc = ev.get("app_desc") or {}
    crypto = ev.get("crypto") or {}
    db = ev.get("package_db") or {}
    verifiable = bool(image.get("verifiable"))
    return {
        "id": entry["id"],
        "name": entry.get("name", entry["id"]),
        "device_class": entry["device_class"],
        "class_label": entry.get("class_label", entry["device_class"]),
        "project": entry["project"],
        "edge_ai_family": entry.get("edge_ai_family"),
        "release": f"{entry['repo']}@{entry['tag']}",
        "member": locked["member"],
        "format": image.get("format"),
        "label": UNPACKED if verifiable else UNVERIFIABLE,
        "reason": None if verifiable else image.get("reason"),
        "evidence": {
            "build_descriptor": (f"{desc['project_name']} {desc['version']}".strip() or None) if desc else None,
            "package_db": db.get("kind"),
            "packages": db.get("packages", 0),
            "elf_files": ev.get("elf_files", 0),
            "version_strings": len(ev.get("versions", [])) + len(ev.get("binary_strings", [])),
            "crypto_libraries": len(crypto.get("libraries", [])),
            "algorithms": len(crypto.get("algorithms", [])),
            "certificates": len(crypto.get("certificates", [])),
            "models": len(ev.get("models", [])),
            "tflite_by_signature": raw["tflite_by_signature"],
            "ml_runtime": raw["ml_runtime"] is not None or bool(ev.get("runtime")),
        },
        "published_boms": locked["release"]["published_boms"],
        "release_assets": locked["release"]["assets"],
        "summary": report["summary"],
        "elapsed_s": report["elapsed_s"],
    }


def scan_entry(entry: dict, locked: dict, client, work: Path, keep: bool = False,
               clock: Callable[[], float] = time.monotonic) -> tuple[dict, dict]:
    """(full scan report, result row). The member file is deleted afterwards unless ``keep``."""
    started = clock()
    path = fetch_member(entry, locked, client, work)
    try:
        report = scan_mod.scan(path, [])
        report["byte_evidence"] = byte_evidence(path, config.load("rules"))
    finally:
        if not keep:
            shutil.rmtree(path.parent, ignore_errors=True)
    report["fetch_s"] = round(clock() - started - report["elapsed_s"], 3)
    return report, row(entry, locked, report)


def summarise(rows: list[dict]) -> dict[str, Any]:
    classes = sorted({r["device_class"] for r in rows})
    families = sorted({r["edge_ai_family"] for r in rows if r["edge_ai_family"]})
    with_models = sorted({r["edge_ai_family"] for r in rows if r["edge_ai_family"] and r["evidence"]["models"]})
    return {
        "schema": RESULT_SCHEMA,
        "images": rows,
        "totals": {
            "images": len(rows),
            "device_classes": len(classes),
            "projects": len({r["project"] for r in rows}),
            "unpacked": sum(1 for r in rows if r["label"] == UNPACKED),
            "unverifiable": sum(1 for r in rows if r["label"] == UNVERIFIABLE),
            "edge_ai_families": len(families),
            "edge_ai_families_with_embedded_models": len(with_models),
            "embedded_models": sum(r["evidence"]["models"] for r in rows),
            "runtime_without_model": sum(1 for r in rows if r["evidence"]["ml_runtime"] and not r["evidence"]["models"]),
            "releases_with_published_bom": len({r["release"] for r in rows if r["published_boms"]}),
            "releases": len({r["release"] for r in rows}),
            "findings": sum(r["summary"]["findings"] for r in rows),
        },
    }


def default_work() -> Path:
    return cache_dir() / "domains" / "work"


def read_lock(path: Path = LOCK_FILE) -> dict[str, dict]:
    return {r["id"]: r for r in json.loads(Path(path).read_text(encoding="utf-8"))["images"]}
