"""Synthetic TFLite flatbuffers and an ESPHome-like release built at test time (no real models)."""

from __future__ import annotations

import json
from pathlib import Path

import flatbuffers
import tflite

from tests.fixtures import make_esp32

INT8, UINT8 = tflite.TensorType.INT8, tflite.TensorType.UINT8


def _vector(b: flatbuffers.Builder, items: list, prepend: str, size: int) -> int:
    b.StartVector(size, len(items), size)
    for item in reversed(items):
        getattr(b, prepend)(item)
    return b.EndVector()


def _tensor(b, shape, dtype, buffer, name, scale=None, zero=None) -> int:
    name_off, shape_off = b.CreateString(name), _vector(b, shape, "PrependInt32", 4)
    quant = None
    if scale is not None:
        s, z = _vector(b, [scale], "PrependFloat32", 4), _vector(b, [zero], "PrependInt64", 8)
        b.StartObject(4)
        b.PrependUOffsetTRelativeSlot(2, s, 0)
        b.PrependUOffsetTRelativeSlot(3, z, 0)
        quant = b.EndObject()
    b.StartObject(5)
    b.PrependUOffsetTRelativeSlot(0, shape_off, 0)
    b.PrependInt8Slot(1, dtype, 0)
    b.PrependUint32Slot(2, buffer, 0)
    b.PrependUOffsetTRelativeSlot(3, name_off, 0)
    if quant is not None:
        b.PrependUOffsetTRelativeSlot(4, quant, 0)
    return b.EndObject()


def build_tflite(ops=("CONV_2D", "FULLY_CONNECTED"), payload: bytes = b"\x07" * 64, version: int = 3,
                 description: str = "synthetic", subgraphs: int = 1) -> bytes:
    """A small, schema-valid TFLite model: one subgraph, one operator per op code, two buffers."""
    b = flatbuffers.Builder(1024)
    desc = b.CreateString(description)
    data = b.CreateByteVector(payload)
    b.StartObject(3)
    b.PrependUOffsetTRelativeSlot(0, data, 0)
    buf1 = b.EndObject()
    b.StartObject(3)
    buf0 = b.EndObject()
    buffers = _vector(b, [buf0, buf1], "PrependUOffsetTRelative", 4)
    codes = []
    for op in ops:
        code = getattr(tflite.BuiltinOperator, op)
        b.StartObject(4)
        b.PrependInt8Slot(0, min(code, 127), 0)
        b.PrependInt32Slot(2, 1, 1)
        b.PrependInt32Slot(3, code, 0)
        codes.append(b.EndObject())
    op_codes = _vector(b, codes, "PrependUOffsetTRelative", 4)
    graphs = []
    for _ in range(subgraphs):
        t_in = _tensor(b, [1, 3, 40], INT8, 0, "input", 0.1, -128)
        t_out = _tensor(b, [1, 1], UINT8, 1, "output", 0.00390625, 0)
        tensors = _vector(b, [t_in, t_out], "PrependUOffsetTRelative", 4)
        operators = []
        for index in range(len(ops)):
            ins, outs = _vector(b, [0], "PrependInt32", 4), _vector(b, [1], "PrependInt32", 4)
            b.StartObject(3)
            b.PrependUint32Slot(0, index, 0)
            b.PrependUOffsetTRelativeSlot(1, ins, 0)
            b.PrependUOffsetTRelativeSlot(2, outs, 0)
            operators.append(b.EndObject())
        op_vec = _vector(b, operators, "PrependUOffsetTRelative", 4)
        ins, outs = _vector(b, [0], "PrependInt32", 4), _vector(b, [1], "PrependInt32", 4)
        name = b.CreateString("main")
        b.StartObject(5)
        b.PrependUOffsetTRelativeSlot(0, tensors, 0)
        b.PrependUOffsetTRelativeSlot(1, ins, 0)
        b.PrependUOffsetTRelativeSlot(2, outs, 0)
        b.PrependUOffsetTRelativeSlot(3, op_vec, 0)
        b.PrependUOffsetTRelativeSlot(4, name, 0)
        graphs.append(b.EndObject())
    sub_vec = _vector(b, graphs, "PrependUOffsetTRelative", 4)
    b.StartObject(5)
    b.PrependUint32Slot(0, version, 0)
    b.PrependUOffsetTRelativeSlot(1, op_codes, 0)
    b.PrependUOffsetTRelativeSlot(2, sub_vec, 0)
    b.PrependUOffsetTRelativeSlot(3, desc, 0)
    b.PrependUOffsetTRelativeSlot(4, buffers, 0)
    b.Finish(b.EndObject(), file_identifier=b"TFL3")
    return bytes(b.Output())


def voice_payload(models: list[bytes], esphome: str = "2026.11.0", project: str = "26.11.0",
                  runtime: bool = True) -> bytes:
    """Segment bytes resembling an ESPHome build: version strings, runtime strings, embedded models."""
    out = b"\0ESPHome version " + esphome.encode() + b" compiled on %s\0"
    out += b"\0Project Test.Voice version " + project.encode() + b"\0"
    if runtime:
        out += b"void tflite::MicroInterpreter::Invoke()\0"
    for model in models:
        out += b"\0" * (-len(out) % 8) + model + b"\xaa" * 24
    return out


def write_release(tmp: Path, models: dict[str, bytes], version: str = "26.11.0", ota_sha256: str = "",
                  notes: str = "* Update ESPHome to 2026.11.0", extra_manifest: dict | None = None,
                  min_esphome: str = "2024.7.0") -> list[Path]:
    """Release manifest, device YAML and one model manifest + .tflite per entry; returns the documents."""
    docs = tmp / "docs"
    docs.mkdir(parents=True, exist_ok=True)
    manifest = {"name": "Test.Voice", "version": version, "builds": [
        {"chipFamily": "ESP32-S3", "ota": {"path": "voice.ota.bin", "sha256": ota_sha256, "summary": notes}}]}
    (docs / "voice.manifest.json").write_text(json.dumps(manifest))
    lines = ["esphome:", "  name: voice", "  min_version: 2026.1.0", "", "micro_wake_word:", "  id: mww",
             "  models:"]
    paths = [docs / "voice.manifest.json", docs / "voice.yaml"]
    for name, blob in models.items():
        lines += [f"    - model: {name}", f"      id: {name}"]
        mdir = tmp / "models" / name
        mdir.mkdir(parents=True, exist_ok=True)
        (mdir / f"{name}.tflite").write_bytes(blob)
        doc = {"type": "micro", "wake_word": name, "author": "Test Author", "model": f"{name}.tflite",
               "version": 2, "micro": {"minimum_esphome_version": min_esphome}}
        doc.update(extra_manifest or {})
        (mdir / f"{name}.json").write_text(json.dumps(doc))
        paths.append(mdir / f"{name}.json")
    lines += ["  vad:", "  on_wake_word_detected:", "    - logger.log: hi", "", "logger:"]
    (docs / "voice.yaml").write_text("\n".join(lines) + "\n")
    return paths


def build_elf(symbols: list[str]) -> bytes:
    """Minimal ELF64 relocatable file with a .symtab naming ``symbols`` (enough for pyelftools)."""
    import struct

    strtab = b"\0" + b"".join(s.encode() + b"\0" for s in symbols)
    entries, pos = [b"\0" * 24], 1
    for s in symbols:
        entries.append(struct.pack("<IBBHQQ", pos, 0x12, 0, 1, 0, 0))
        pos += len(s) + 1
    symtab = b"".join(entries)
    shstr = b"\0.symtab\0.strtab\0.shstrtab\0"
    body_off = 64
    offs = [body_off, body_off + len(symtab), body_off + len(symtab) + len(strtab)]
    shoff = offs[2] + len(shstr)
    shoff += -shoff % 8
    head = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
    head += struct.pack("<HHIQQQIHHHHHH", 1, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 4, 3)
    sh = struct.Struct("<IIQQQQIIQQ")
    sections = [sh.pack(0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
                sh.pack(1, 2, 0, 0, offs[0], len(symtab), 2, 1, 8, 24),
                sh.pack(9, 3, 0, 0, offs[1], len(strtab), 0, 0, 1, 0),
                sh.pack(17, 3, 0, 0, offs[2], len(shstr), 0, 0, 1, 0)]
    data = head + symtab + strtab + shstr
    return data + b"\0" * (shoff - len(data)) + b"".join(sections)
