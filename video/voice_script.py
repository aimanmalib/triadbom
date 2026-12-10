"""Write video/narration.json (the narration the voice tool reads) from slides/content.json.

One source of truth: every line is the `say` text of a segment in slides/content.json with its
{tokens} filled from results/ exactly as the slides and video/narration.md are. `sebut` maps names a
speech engine tends to misread to how they should be spoken; captions keep the written form.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
VOICE_INPUT = "skrip.json"  # input name fixed by the external voice tool; ignored by git

# Spoken forms of names; the burned captions show the written form.
PRONOUNCE = {
    "TriadBOM": "Triad-BOM",
    "OpenWrt": "Open W R T",
    "ESP32": "E S P 32",
    "SquashFS": "Squash F S",
    "CycloneDX": "Cyclone D X",
    "mbedTLS": "embed T L S",
    "SBOMs": "S-BOMs",
    "SBOM": "S-BOM",
    "CBOM": "C-BOM",
    "F1": "F one",
    "ESP-IDF": "E S P I D F",
    "LibTomCrypt": "Lib Tom Crypt",
    "LibTomMath": "Lib Tom Math",
}

# Per-line spoken overrides, they take precedence over PRONOUNCE (the opening line was misheard as another word).
LINE_PRONOUNCE = {"title": {"TriadBOM": "Try-add BOM"}}


def spoken_forms(line_id: str) -> dict[str, str]:
    """Written name -> spoken form for one narration line (what the captions must look for in the audio)."""
    return {**PRONOUNCE, **LINE_PRONOUNCE.get(line_id, {})}


def _slides():
    spec = importlib.util.spec_from_file_location("triadbom_build_slides", ROOT / "slides" / "build_slides.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def build(content: dict, values: dict[str, str], fill) -> dict:
    lines = []
    for seg in content["segments"]:
        line = {"id": seg["id"], "sari": fill(seg["say"], values)}
        if seg["id"] in LINE_PRONOUNCE:
            spoken = line["sari"]
            for word, say in spoken_forms(seg["id"]).items():
                spoken = re.sub(rf"(?<![\w.]){re.escape(word)}(?!\w)", say, spoken)
            line["baca"] = spoken
        lines.append(line)
    return {"_note": "Written by video/voice_script.py from slides/content.json; do not edit by hand.",
            "sebut": PRONOUNCE, "baris": lines}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--content", type=Path, default=ROOT / "slides" / "content.json")
    ap.add_argument("--results", type=Path, default=ROOT / "results")
    ap.add_argument("--out", type=Path, default=HERE / "narration.json")
    ap.add_argument("--no-voice-copy", dest="voice_copy", action="store_false",
                    help=f"do not write the untracked video/{VOICE_INPUT} copy the voice tool reads")
    args = ap.parse_args(argv)
    bs = _slides()
    content = json.loads(args.content.read_text(encoding="utf-8"))
    values = bs.token_values(content, args.results, ROOT)
    data = build(content, values, bs.fill)
    text = json.dumps(data, ensure_ascii=False, indent=1) + "\n"
    args.out.write_text(text, encoding="utf-8")
    if args.voice_copy:  # the voice tool reads its input under a fixed local name (untracked)
        (HERE / VOICE_INPUT).write_text(text, encoding="utf-8")
    print(f"{args.out.name}: {len(data['baris'])} lines", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
