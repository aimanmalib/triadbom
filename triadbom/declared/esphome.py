"""Declared documents of an ESPHome firmware release (paper Sec. 3, "non-BOM claims").

* release manifest (``*.manifest.json``): product version, OTA image hash, release-notes summary;
* device YAML: the ``micro_wake_word`` model list and ``esphome: min_version``;
* model manifests (``<model>.json``) with their ``.tflite`` file: the AI-BOM claims.

The YAML reader is deliberately narrow (indentation-based, no tags or anchors): it reads only the
keys above and never evaluates anything. Unknown documents raise :class:`UnsupportedDocument`.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from triadbom.declared.claims import UnsupportedDocument
from triadbom.model import Claim


@dataclass
class DeclaredModel:
    model_id: str
    reference: str  # as written in the YAML (URL or short name)
    manifest: dict[str, Any]
    manifest_file: str
    manifest_sha256: str
    model_file: str = ""
    model_sha256: str = ""
    model_bytes: bytes = field(default=b"", repr=False)
    repo_license: str = ""  # licence of the repository publishing the model, when known

    def claim(self, attribute: str, value: Any, pointer: str = "") -> Claim:
        return Claim("aibom", self.model_id, attribute, value, self.manifest_file, pointer)


@dataclass
class ReleaseDocs:
    manifest: dict[str, Any] | None = None
    manifest_file: str = ""
    yaml_models: list[dict[str, str]] = field(default_factory=list)
    yaml_min_version: str = ""
    yaml_file: str = ""
    models: list[DeclaredModel] = field(default_factory=list)

    def summary(self) -> list[dict[str, Any]]:
        out = []
        if self.manifest is not None:
            out.append({"kind": "release-manifest", "file": self.manifest_file, "version": self.manifest.get("version")})
        if self.yaml_file:
            out.append({"kind": "device-yaml", "file": self.yaml_file, "models": [m["id"] for m in self.yaml_models],
                        "min_version": self.yaml_min_version})
        out += [{"kind": "model-manifest", "file": m.manifest_file, "model": m.model_id, "model_file": m.model_file,
                 "model_sha256": m.model_sha256} for m in self.models]
        return out


# --- YAML (narrow reader) ---------------------------------------------------------------

def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _block(lines: list[str], key: str, start: int = 0, indent: int = 0) -> tuple[int, int] | None:
    """Line range of the mapping value of ``key`` at ``indent``."""
    for i in range(start, len(lines)):
        line = lines[i]
        if _indent(line) == indent and line.strip().split("#", 1)[0].rstrip() == f"{key}:":
            end = i + 1
            while end < len(lines) and (not lines[end].strip() or _indent(lines[end]) > indent
                                        or lines[end].lstrip().startswith("#")):
                end += 1
            return i + 1, end
    return None


def _scalar(text: str) -> str:
    return text.split(" #", 1)[0].strip().strip("'\"")


def parse_yaml(text: str) -> tuple[list[dict[str, str]], str]:
    """(models, esphome.min_version). Models = ``micro_wake_word.models`` items plus the VAD model."""
    lines = text.splitlines()
    min_version = ""
    esp = _block(lines, "esphome")
    if esp:
        for line in lines[esp[0]:esp[1]]:
            m = re.match(r"^\s+min_version:\s*(.+)$", line)
            if m and _indent(line) == 2:
                min_version = _scalar(m.group(1))
    models: list[dict[str, str]] = []
    mww = _block(lines, "micro_wake_word")
    if not mww:
        return models, min_version
    body = lines[:mww[1]]
    mod = _block(body, "models", mww[0], 2)
    if mod:
        current: dict[str, str] | None = None
        for line in body[mod[0]:mod[1]]:
            item = re.match(r"^\s*-\s+(model|id):\s*(.+)$", line)
            field_ = re.match(r"^\s+(model|id|internal):\s*(.+)$", line)
            if item:
                current = {item.group(1): _scalar(item.group(2))}
                models.append(current)
            elif field_ and current is not None:
                current[field_.group(1)] = _scalar(field_.group(2))
    vad_line = next((line for line in body[mww[0]:] if _indent(line) == 2 and line.strip().startswith("vad:")), None)
    if vad_line is not None:
        vad = _block(body, "vad", mww[0], 2)
        ref = ""
        if vad:
            for line in body[vad[0]:vad[1]]:
                m = re.match(r"^\s+model:\s*(.+)$", line)
                if m:
                    ref = _scalar(m.group(1))
        models.append({"model": ref or "vad", "id": "vad", "kind": "vad"})
    for m in models:
        m.setdefault("id", Path(m.get("model", "")).stem)
    return models, min_version


# --- JSON documents ------------------------------------------------------------------------

def is_release_manifest(doc: Any) -> bool:
    return isinstance(doc, dict) and isinstance(doc.get("builds"), list) and "version" in doc


def is_model_manifest(doc: Any) -> bool:
    return isinstance(doc, dict) and doc.get("type") in ("micro", "openwakeword") and "model" in doc


def ota_claims(manifest: dict[str, Any], source: str) -> list[Claim]:
    out = [Claim("doc", "product", "version", manifest.get("version", ""), source, "/version")]
    for i, build in enumerate(manifest.get("builds", [])):
        ota = build.get("ota") or {}
        if ota.get("sha256"):
            out.append(Claim("doc", ota.get("path", ""), "sha256", ota["sha256"], source, f"/builds/{i}/ota/sha256"))
        if ota.get("summary"):
            out.append(Claim("doc", "release-notes", "summary", ota["summary"], source, f"/builds/{i}/ota/summary"))
    return out


def load_model(path: Path, model_id: str = "", reference: str = "", repo_license: str = "") -> DeclaredModel:
    raw = path.read_bytes()
    doc = json.loads(raw)
    if not is_model_manifest(doc):
        raise UnsupportedDocument(f"{path.name}: not a model manifest")
    model = DeclaredModel(model_id or path.stem, reference or path.name, doc, path.name,
                          hashlib.sha256(raw).hexdigest(), repo_license=repo_license)
    model_path = path.parent / Path(str(doc["model"])).name
    if model_path.is_file():
        model.model_bytes = model_path.read_bytes()
        model.model_file = model_path.name
        model.model_sha256 = hashlib.sha256(model.model_bytes).hexdigest()
    return model


def load(paths: list[Path], licenses: dict[str, str] | None = None) -> ReleaseDocs:
    """Read every document; ``licenses`` maps a model manifest file name to its repository licence."""
    docs = ReleaseDocs()
    licenses = licenses or {}
    for path in paths:
        if path.suffix.lower() in (".yaml", ".yml"):
            docs.yaml_models, docs.yaml_min_version = parse_yaml(path.read_text(encoding="utf-8", errors="replace"))
            docs.yaml_file = path.name
            continue
        try:
            doc = json.loads(path.read_bytes())
        except json.JSONDecodeError as exc:
            raise UnsupportedDocument(f"{path}: not JSON ({exc.msg})") from exc
        if is_release_manifest(doc):
            docs.manifest, docs.manifest_file = doc, path.name
        elif is_model_manifest(doc):
            docs.models.append(load_model(path, repo_license=licenses.get(path.name, "")))
        else:
            raise UnsupportedDocument(f"{path}: not an ESPHome release or model manifest")
    by_file = {Path(m.get("model", "")).name: m for m in docs.yaml_models}
    for model in docs.models:  # name the models as the YAML does
        ref = by_file.get(model.manifest_file) or next(
            (m for m in docs.yaml_models if m.get("model") == Path(model.manifest_file).stem), None)
        if ref:
            model.model_id, model.reference = ref["id"], ref["model"]
    return docs
