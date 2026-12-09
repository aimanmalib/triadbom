"""Synthetic TFLite flatbuffers and an ESPHome-like release built at test time (no real models)."""

from __future__ import annotations

import json
from pathlib import Path

from tests.fixtures import make_esp32
from triadbom.bench.synth import INT8, UINT8, build_tflite  # noqa: F401 (re-exported for the tests)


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
