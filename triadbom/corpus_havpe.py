"""Home Assistant Voice PE corpus (paper Sec. 5): lock the release artefacts and declared models, then scan.

The lock (``corpus/havpe.lock.json``) is written once from the GitHub API: release assets carry a
published SHA-256 digest; repository files (device YAML, short-name models) are pinned to a commit
and verified by their git blob hash before their SHA-256 is recorded. Later runs need only the lock.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import time
from pathlib import Path
from typing import Any, Callable

from triadbom import scan as scan_mod
from triadbom.declared import esphome
from triadbom.fetch import FetchError, cache_dir

ROOT = Path(__file__).resolve().parent.parent
CORPUS_FILE = ROOT / "corpus" / "havpe.json"
LOCK_FILE = ROOT / "corpus" / "havpe.lock.json"


def load_config(path: Path = CORPUS_FILE) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def git_blob_sha1(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


class Locker:
    """Builds lock entries; every network read goes through ``client`` (polite, robots-aware)."""

    def __init__(self, client, cfg: dict):
        self.client, self.cfg, self.urls = client, cfg, cfg["urls"]
        self._json: dict[str, Any] = {}

    def api(self, key: str, **kw) -> Any:
        url = self.urls[key].format(**kw)
        if url not in self._json:
            self._json[url] = json.loads(self.client.get_bytes(url))
        return self._json[url]

    def release_asset(self, repo: str, tag: str, name: str) -> dict:
        for asset in self.api("api_release", repo=repo, tag=tag)["assets"]:
            if asset["name"] == name:
                algo, _, digest = (asset.get("digest") or "").partition(":")
                if algo != "sha256":
                    raise FetchError(f"{repo} {tag} {name}: no published sha256 digest")
                return {"name": name, "url": self.urls["release_asset"].format(repo=repo, tag=tag, name=name),
                        "sha256": digest, "size": asset["size"]}
        raise FetchError(f"{repo} {tag}: asset {name} not found")

    def repo_file(self, repo: str, ref: str, path: str) -> tuple[dict, bytes]:
        commit = self.api("api_commit", repo=repo, ref=ref)["sha"]
        tree = {e["path"]: e["sha"] for e in self.api("api_tree", repo=repo, ref=commit)["tree"]}
        if path not in tree:
            raise FetchError(f"{repo}@{commit}: {path} not found")
        url = self.urls["raw"].format(repo=repo, ref=commit, path=path)
        data = self.client.get_bytes(url)
        if git_blob_sha1(data) != tree[path]:
            raise FetchError(f"{url}: git blob hash mismatch")
        entry = {"name": Path(path).name, "url": url, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
                 "repo": repo, "ref": ref, "commit": commit}
        return entry, data

    def license(self, repo: str) -> str:
        return (self.api("api_repo", repo=repo).get("license") or {}).get("spdx_id") or ""

    def model(self, ref: dict) -> dict:
        m = re.match(self.cfg["release_model_url"], ref["model"])
        if m:
            repo, tag = m.group("repo"), m.group("tag")
            manifest = self.release_asset(repo, tag, m.group("file"))
            raw = self.client.get_bytes(manifest["url"])
            if hashlib.sha256(raw).hexdigest() != manifest["sha256"]:
                raise FetchError(f"{manifest['url']}: sha256 mismatch")
            doc = json.loads(raw)
            model = self.release_asset(repo, tag, Path(doc["model"]).name)
        else:
            short = self.cfg["short_model"]
            repo = short["repo"]
            path = short["path"].format(name=ref["model"])
            manifest, raw = self.repo_file(repo, short["ref"], path)
            doc = json.loads(raw)
            model, _ = self.repo_file(repo, short["ref"], str(Path(path).parent / Path(doc["model"]).name))
        if not esphome.is_model_manifest(doc):
            raise FetchError(f"{manifest['url']}: not a model manifest")
        return {"id": ref["id"], "reference": ref["model"], "repo": repo, "license": self.license(repo),
                "manifest": manifest, "model": model}

    def release(self, tag: str) -> dict:
        cfg, repo = self.cfg, self.cfg["repo"]
        yaml_entry, yaml_raw = self.repo_file(repo, tag, cfg["yaml"])
        refs, _ = esphome.parse_yaml(yaml_raw.decode("utf-8", "replace"))
        return {
            "tag": tag,
            "image": self.release_asset(repo, tag, cfg["assets"]["image"]),
            "manifest": self.release_asset(repo, tag, cfg["assets"]["manifest"]),
            "elf": self.release_asset(repo, tag, cfg["assets"]["elf"]) if tag in cfg["elf_releases"] else None,
            "yaml": yaml_entry,
            "models": [self.model(r) for r in refs],
        }


def build_lock(client, cfg: dict) -> dict:
    locker = Locker(client, cfg)
    return {"schema": "triadbom.havpe-lock/1", "repo": cfg["repo"],
            "releases": [locker.release(tag) for tag in cfg["releases"]]}


def _files(entry: dict) -> list[tuple[str, dict]]:
    """(relative destination, lock item) for every artefact of one release."""
    out = [("image/" + entry["image"]["name"], entry["image"]), ("docs/" + entry["manifest"]["name"], entry["manifest"]),
           ("docs/" + entry["yaml"]["name"], entry["yaml"])]
    if entry.get("elf"):
        out.append(("image/" + entry["elf"]["name"], entry["elf"]))
    for m in entry["models"]:
        # one directory per model: manifests from different repositories may share a file name
        out += [(f"models/{m['id']}/{m['manifest']['name']}", m["manifest"]),
                (f"models/{m['id']}/{m['model']['name']}", m["model"])]
    return out


def fetch_release(entry: dict, client, work: Path) -> Path:
    base = work / entry["tag"]
    for rel, item in _files(entry):
        dest = base / rel
        if not (dest.is_file() and hashlib.sha256(dest.read_bytes()).hexdigest() == item["sha256"]):
            client.download(item["url"], dest, item["sha256"])
    return base


def scan_release(entry: dict, client, work: Path, keep: bool = False,
                 clock: Callable[[], float] = time.monotonic) -> dict:
    """Download (verified), scan, and delete the image and ELF unless ``keep``; return the report."""
    started = clock()
    base = fetch_release(entry, client, work)
    fetched = clock() - started
    image = base / "image" / entry["image"]["name"]
    elf = base / "image" / entry["elf"]["name"] if entry.get("elf") else None
    docs = [base / "docs" / entry["manifest"]["name"], base / "docs" / entry["yaml"]["name"]]
    docs += [base / "models" / m["id"] / m["manifest"]["name"] for m in entry["models"]]
    licenses = {m["manifest"]["name"]: m["license"] for m in entry["models"] if m.get("license")}
    try:
        report = scan_mod.scan(image, docs, elf_path=elf, licenses=licenses)
    finally:
        if not keep:
            shutil.rmtree(base / "image", ignore_errors=True)
    report["release"] = entry["tag"]
    report["fetch_s"] = round(fetched, 3)
    return report


def summarise(reports: list[dict]) -> dict:
    """``results/havpe_evidence.json``: one row per release, numbers taken from the scan reports."""
    rows = []
    for r in reports:
        ev = r["evidence"]
        strings_ = {f"{s['subject']}.{s['attribute']}": s["value"] for s in ev.get("binary_strings", [])}
        desc = ev.get("app_desc") or {}
        rows.append({
            "release": r["release"],
            "image_sha256": r["image"]["sha256"],
            "project_version": strings_.get("project.version"),
            "esphome_version": strings_.get("esphome.version"),
            "idf_version": desc.get("idf_version"),
            "embedded_models": len(ev.get("models", [])),
            "declared_models": sum(1 for d in r["documents"] if d.get("kind") == "model-manifest"),
            "matched_models": sum(1 for m in ev.get("models", []) if m.get("declared_as")),
            "models": [{"declared_as": m.get("declared_as"), "sha256": m["sha256"], "size": m["size"],
                        "size_method": m["size_method"], "operators": m["operators"]} for m in ev.get("models", [])],
            "elf_bound": (ev.get("elf") or {}).get("bound"),
            "kernels": len((ev.get("elf") or {}).get("kernels", [])),
            "summary": r["summary"],
            "elapsed_s": r["elapsed_s"],
        })
    return {"schema": "triadbom.havpe-evidence/1", "releases": rows,
            "totals": {"releases": len(rows), "embedded_models": sum(x["embedded_models"] for x in rows),
                       "findings": sum(x["summary"]["findings"] for x in rows)}}


def default_work() -> Path:
    return cache_dir() / "havpe"
