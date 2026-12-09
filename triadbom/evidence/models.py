"""AI model evidence (paper Sec. 3): model files by extension and TFLite flatbuffers embedded in binaries.

A TFLite model is a flatbuffer whose file identifier ``TFL3`` sits at bytes 4-8. A candidate is
accepted only when the root table parses, the schema version is the configured one and there is
at least one subgraph. The bytes are read, never executed or interpreted by a runtime.

Embedded models carry no length field, so the size is estimated from the farthest vector, string
or table the schema reaches ("estimated"); a byte-exact match with a declared model file makes it
"exact". Settings live in ``data/rules.json`` under "ai".
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import tflite

from triadbom.model import Evidence
from triadbom.rootfs import image_path, walk_files

_OPS = {v: k for k, v in vars(tflite.BuiltinOperator).items() if not k.startswith("_")}
_TYPES = {v: k for k, v in vars(tflite.TensorType).items() if not k.startswith("_")}
_PARSE_ERRORS = (IndexError, struct.error, ValueError, TypeError, AttributeError, UnicodeDecodeError)


@dataclass
class TensorInfo:
    shape: list[int]
    dtype: str
    scale: list[float] = field(default_factory=list)
    zero_point: list[int] = field(default_factory=list)


@dataclass
class ModelInfo:
    format: str
    offset: int  # byte offset inside the containing artefact
    size: int
    size_method: str  # exact | estimated | file
    sha256: str
    schema_version: int
    subgraphs: int
    operators: list[str]
    inputs: list[TensorInfo]
    outputs: list[TensorInfo]
    description: str = ""
    container: str = ""  # "/"-rooted path of the file holding the model

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def evidence(self, attribute: str = "present", value: Any = None) -> Evidence:
        return Evidence("model", self.sha256, attribute, self.sha256 if value is None else value, self.container,
                        self.offset, self.sha256, f"{self.format}-{self.size_method}")


# --- flatbuffer extent -------------------------------------------------------------------

def _vec_end(tab, slot: int, elem: int) -> int:
    o = tab.Offset(slot)
    return tab.Vector(o) + tab.VectorLen(o) * elem if o else 0


def _str_end(tab, slot: int) -> int:
    o = tab.Offset(slot)
    return tab.Vector(o) + tab.VectorLen(o) + 1 if o else 0


def _table_end(tab) -> int:
    vtable = tab.Pos - struct.unpack_from("<i", tab.Bytes, tab.Pos)[0]
    return tab.Pos + struct.unpack_from("<H", tab.Bytes, vtable + 2)[0]


def _subtable(tab, slot: int):
    o = tab.Offset(slot)
    return type(tab)(tab.Bytes, tab.Indirect(o + tab.Pos)) if o else None


def _extent(m) -> int:
    """End offset of the farthest object the TFLite schema reaches from the root table."""
    t = m._tab
    ends = [_table_end(t), _str_end(t, 10)] + [_vec_end(t, s, 4) for s in (6, 8, 12, 14, 16, 18)]
    for i in range(m.OperatorCodesLength()):
        oc = m.OperatorCodes(i)._tab
        ends += [_table_end(oc), _str_end(oc, 6)]
    for i in range(m.BuffersLength()):
        bt = m.Buffers(i)._tab
        ends += [_table_end(bt), _vec_end(bt, 4, 1)]
    for i in range(m.MetadataLength()):
        mt = m.Metadata(i)._tab
        ends += [_table_end(mt), _str_end(mt, 4)]
    for i in range(m.SignatureDefsLength()):
        ends.append(_table_end(m.SignatureDefs(i)._tab))
    for s in range(m.SubgraphsLength()):
        sg = m.Subgraphs(s)
        st = sg._tab
        ends += [_table_end(st), _str_end(st, 12)] + [_vec_end(st, slot, 4) for slot in (4, 6, 8, 10)]
        for i in range(sg.TensorsLength()):
            tensor = sg.Tensors(i)
            tt = tensor._tab
            ends += [_table_end(tt), _vec_end(tt, 4, 4), _str_end(tt, 10), _vec_end(tt, 16, 4)]
            q = _subtable(tt, 12)
            if q is not None:
                ends += [_table_end(q), _vec_end(q, 4, 4), _vec_end(q, 6, 4), _vec_end(q, 8, 4), _vec_end(q, 10, 8)]
        for i in range(sg.OperatorsLength()):
            ot = sg.Operators(i)._tab
            ends += [_table_end(ot), _vec_end(ot, 6, 4), _vec_end(ot, 8, 4), _vec_end(ot, 14, 1), _vec_end(ot, 18, 4)]
            opts = _subtable(ot, 12)
            if opts is not None:
                ends.append(_table_end(opts))
    return max(ends)


# --- parsing -----------------------------------------------------------------------------

def _tensor(sg, index: int) -> TensorInfo:
    t = sg.Tensors(index)
    info = TensorInfo([int(x) for x in (t.ShapeAsNumpy() if t.ShapeLength() else [])], _TYPES.get(t.Type(), str(t.Type())))
    q = t.Quantization()
    if q is not None:
        info.scale = [round(float(x), 9) for x in (q.ScaleAsNumpy() if q.ScaleLength() else [])]
        info.zero_point = [int(x) for x in (q.ZeroPointAsNumpy() if q.ZeroPointLength() else [])]
    return info


def _op_name(oc) -> str:
    code = max(oc.BuiltinCode(), oc.DeprecatedBuiltinCode())
    if code == tflite.BuiltinOperator.CUSTOM and oc.CustomCode():
        return "CUSTOM:" + oc.CustomCode().decode("utf-8", "replace")
    return _OPS.get(code, f"BUILTIN_{code}")


def parse_tflite(buf: bytes, cfg: dict) -> dict | None:
    """Parse a TFLite flatbuffer starting at byte 0 of ``buf``; None when it is not a valid model."""
    if len(buf) < 8 or buf[4:8] != cfg["tflite_identifier"].encode():
        return None
    try:
        root = struct.unpack_from("<I", buf, 0)[0]
        if not 8 <= root < len(buf):
            return None
        m = tflite.Model.GetRootAsModel(buf, 0)
        if m.Version() != cfg["tflite_schema_version"] or m.SubgraphsLength() < 1:
            return None
        sg = m.Subgraphs(0)
        size = _extent(m)
        if size > len(buf):
            return None
        size = min(len(buf), (size + 3) & ~3)  # flatbuffers align the first-written object to 4 bytes
        return {
            "schema_version": m.Version(),
            "subgraphs": m.SubgraphsLength(),
            "operators": sorted({_op_name(m.OperatorCodes(i)) for i in range(m.OperatorCodesLength())}),
            "inputs": [_tensor(sg, sg.Inputs(i)) for i in range(sg.InputsLength())],
            "outputs": [_tensor(sg, sg.Outputs(i)) for i in range(sg.OutputsLength())],
            "description": (m.Description() or b"").decode("utf-8", "replace"),
            "size": size,
        }
    except _PARSE_ERRORS:
        return None


def _info(parsed: dict, blob: bytes, offset: int, method: str, container: str) -> ModelInfo:
    return ModelInfo("tflite", offset, len(blob), method, hashlib.sha256(blob).hexdigest(), parsed["schema_version"],
                     parsed["subgraphs"], parsed["operators"], parsed["inputs"], parsed["outputs"],
                     parsed["description"], container)


def embedded_tflite(data: bytes, cfg: dict, container: str = "/", known: dict[str, bytes] | None = None) -> list[ModelInfo]:
    """Every valid TFLite flatbuffer inside ``data``. ``known`` maps declared sha256 -> model bytes."""
    found: list[ModelInfo] = []
    ident = cfg["tflite_identifier"].encode()
    known = known or {}
    pos = data.find(ident, 4)
    while pos != -1:
        start = pos - 4
        window = data[start:start + cfg["tflite_max_model_bytes"]]
        parsed = parse_tflite(window, cfg)
        if parsed is not None:
            blob, method = window[:parsed["size"]], "estimated"
            for model_bytes in known.values():
                if window.startswith(model_bytes):
                    blob, method = model_bytes, "exact"
                    break
            found.append(_info(parsed, blob, start, method, container))
            pos = data.find(ident, start + len(blob) + 4)
        else:
            pos = data.find(ident, pos + 1)
    return found


def model_file(path: Path, cfg: dict, shown_as: str) -> ModelInfo | None:
    data = path.read_bytes()
    parsed = parse_tflite(data, cfg)
    if parsed is None:
        return None
    return _info(parsed, data, 0, "file", shown_as)


def scan_files(root: Path, cfg: dict) -> tuple[list[ModelInfo], list[Evidence]]:
    """Model files in a root filesystem: parsed TFLite models, plus every other model-extension file."""
    parsed, other = [], []
    exts = tuple(cfg["model_extensions"])
    for path in walk_files(root):
        if not path.name.lower().endswith(exts):
            continue
        shown = image_path(root, path)
        info = model_file(path, cfg, shown) if path.suffix.lower() == ".tflite" else None
        if info is not None:
            parsed.append(info)
        else:
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            other.append(Evidence("file", path.name, "model_file", path.suffix.lower(), shown, 0, digest, "extension"))
    return parsed, other
