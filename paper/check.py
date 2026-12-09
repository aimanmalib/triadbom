"""Check paper/main.pdf against the submission limits and write results/paper_check.json.

Limits (Track 2 call): main body at most 5 pages, at most 7 pages in total
including references and appendices, double-column ACM format, fonts embedded.
The checker also rejects unresolved references ("??") and "TBD" markers.

    python3 paper/check.py [--pdf paper/main.pdf] [--out results/paper_check.json]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
LIMITS = {"body_pages": 5, "total_pages": 7}
REFERENCES = re.compile(r"^\s*REFERENCES\s*$", re.MULTILINE)
TBD = re.compile(r"\bTBD\b|\?\?")


def running_heads(texts: list[str]) -> set[str]:
    """First lines repeated at the top of two or more pages (the author / title running head)."""
    firsts = [t.strip().splitlines()[0].strip() for t in texts if t.strip()]
    return {line for line in firsts if firsts.count(line) >= 2}


def body_pages(texts: list[str]) -> int:
    """Pages up to and including the one where the reference list starts.

    If the heading opens a page (only the running head above it), the body ended on the previous page.
    Without a reference heading the whole document counts as body.
    """
    heads = running_heads(texts)
    for i, text in enumerate(texts):
        m = REFERENCES.search(text)
        if m:
            before = [line for line in text[: m.start()].strip().splitlines() if line.strip() not in heads]
            return i + 1 if "".join(before).strip() else i
    return len(texts)


def _fonts_of(resources, seen: set) -> list[tuple[str, bool]]:
    out: list[tuple[str, bool]] = []
    if not resources:
        return out
    resources = resources.get_object()
    fonts = resources.get("/Font")
    if fonts:
        for ref in fonts.get_object().values():
            font = ref.get_object()
            key = id(font)
            if key in seen:
                continue
            seen.add(key)
            out.append((str(font.get("/BaseFont", "?")), _embedded(font)))
    xobjects = resources.get("/XObject")
    if xobjects:
        for ref in xobjects.get_object().values():
            xo = ref.get_object()
            if xo.get("/Subtype") == "/Form":
                out.extend(_fonts_of(xo.get("/Resources"), seen))
    return out


def _embedded(font) -> bool:
    subtype = font.get("/Subtype")
    if subtype == "/Type3":
        return True  # glyphs are drawn by content streams inside the PDF
    if subtype == "/Type0":
        return all(_embedded(d.get_object()) for d in font.get("/DescendantFonts", []))
    desc = font.get("/FontDescriptor")
    if desc is None:
        return False
    desc = desc.get_object()
    return any(k in desc for k in ("/FontFile", "/FontFile2", "/FontFile3"))


def check(pdf: Path) -> dict:
    from pypdf import PdfReader

    logging.getLogger("pypdf").setLevel(logging.ERROR)

    reader = PdfReader(str(pdf))
    texts = [page.extract_text() or "" for page in reader.pages]
    seen: set = set()
    fonts: list[tuple[str, bool]] = []
    for page in reader.pages:
        fonts.extend(_fonts_of(page.get("/Resources"), seen))
    not_embedded = sorted({name for name, ok in fonts if not ok})
    full = "\n".join(texts)
    width, height = (float(v) for v in reader.pages[0].mediabox[2:]) if reader.pages else (0.0, 0.0)
    result = {
        "schema": "triadbom.paper-check/1",
        "pdf": pdf.name,
        "sha256": hashlib.sha256(pdf.read_bytes()).hexdigest(),
        "total_pages": len(texts),
        "body_pages": body_pages(texts),
        "limits": LIMITS,
        "page_size_pt": [round(width, 1), round(height, 1)],
        "fonts": len(fonts),
        "fonts_embedded": not not_embedded,
        "fonts_not_embedded": not_embedded,
        "tbd": len(TBD.findall(full)),
        "words": len(full.split()),
    }
    result["ok"] = (result["body_pages"] <= LIMITS["body_pages"]
                    and result["total_pages"] <= LIMITS["total_pages"]
                    and result["fonts_embedded"] and result["tbd"] == 0)
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--pdf", type=Path, default=HERE / "main.pdf")
    ap.add_argument("--out", type=Path, default=HERE.parent / "results" / "paper_check.json")
    args = ap.parse_args(argv)
    result = check(args.pdf)
    args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("total_pages", "body_pages", "fonts_embedded", "tbd", "ok")}))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
