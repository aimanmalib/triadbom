#!/usr/bin/env python3
"""Fill the official SafeIoT slide template from slides/content.json and write the video script.

    uv run python slides/build_slides.py                 # slides/triadbom.pptx + video/narration.md
    uv run python slides/build_slides.py --script-only   # only the narration script

Text lives in slides/content.json. Numbers are written as {nMacro} tokens, the same names as the paper's
generated macros (paper/gen_numbers.py), so every figure on a slide or in the narration comes from results/.
{presenter} comes from paper/authors.tex; other {name} tokens come from the "values" object.
Only the template's own layouts are used; the template's sample slides are removed.
Charts are drawn at slide size by slides/charts.py (needs the 'figures' dependency group):
    uv run --group figures python slides/build_slides.py
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
ROOT = HERE.parent
TOKEN = re.compile(r"\{([A-Za-z][A-Za-z0-9_]*)\}")


def _gen_numbers():
    spec = importlib.util.spec_from_file_location("paper_gen_numbers", ROOT / "paper" / "gen_numbers.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def presenter(authors_tex: Path) -> str:
    m = re.search(r"\\author\{([^}]*)\}", authors_tex.read_text(encoding="utf-8"))
    if not m:
        raise ValueError(f"no \\author{{...}} in {authors_tex}")
    return m.group(1).strip()


def triad_values(results: Path) -> dict[str, str]:
    """Seeded errors in the triad example (results/triad_example.json): planted and caught."""
    seeds = json.loads((results / "triad_example.json").read_text(encoding="utf-8"))["seeds"]
    return {"nTriadSeeds": str(len(seeds)), "nTriadSeedsDetected": str(sum(1 for s in seeds if s["detected"]))}


def token_values(content: dict, results: Path, root: Path) -> dict[str, str]:
    """{nMacro} -> plain-text number (LaTeX thousands separator removed), plus content values and presenter."""
    gen = _gen_numbers()
    values = {gen.macro_name(k): v.replace("{,}", ",") for k, v in gen.collect(results, root).items()}
    values.update(triad_values(results))
    values["presenter"] = presenter(root / "paper" / "authors.tex")
    values.update(content.get("values", {}))
    return values


def fill(text: str, values: dict[str, str]) -> str:
    def sub(m: re.Match) -> str:
        if m.group(1) not in values:
            raise KeyError(f"unknown token {{{m.group(1)}}}")
        return values[m.group(1)]
    return TOKEN.sub(sub, text)


def words(text: str) -> int:
    return len(text.split())


def timeline(content: dict, values: dict[str, str]) -> list[dict]:
    """Start time and estimated length of every segment from its narration."""
    wpm, pause = float(content["words_per_minute"]), float(content["pause_s"])
    out, t = [], 0.0
    for seg in content["segments"]:
        say = fill(seg["say"], values)
        dur = words(say) * 60.0 / wpm + pause
        out.append({"id": seg["id"], "start": t, "seconds": dur, "say": say,
                    "visual": (f"slide: {seg['layout']}" if "layout" in seg else
                               f"screen: {fill(seg['screen'], values)}")})
        t += dur
    return out


def _mmss(s: float) -> str:
    s = int(round(s))
    return f"{s // 60}:{s % 60:02d}"


def render_script(content: dict, values: dict[str, str]) -> str:
    rows = timeline(content, values)
    total = rows[-1]["start"] + rows[-1]["seconds"] if rows else 0.0
    lines = ["# TriadBOM pitch video: narration script",
             "",
             "Built by `slides/build_slides.py` from `slides/content.json`; numbers come from `results/`.",
             f"Estimated length at {content['words_per_minute']} words per minute: **{_mmss(total)}** "
             f"(limit {_mmss(content['max_seconds'])}).",
             ""]
    slide_no = 0
    for row, seg in zip(rows, content["segments"]):
        if "layout" in seg:
            slide_no += 1
            head = f"Slide {slide_no}"
        else:
            head = "Screen recording"
        lines += [f"## {_mmss(row['start'])} {head}: {row['id']} (~{row['seconds']:.0f} s)", "",
                  f"*Visual: {row['visual']}*", "", row["say"], ""]
    return "\n".join(lines)


def _drop_sample_slides(prs) -> None:
    ids = prs.slides._sldIdLst
    for sld in list(ids):
        prs.part.drop_rel(sld.rId)
        ids.remove(sld)


def _set_text(placeholder, value, values: dict[str, str]) -> None:
    """One paragraph per list item; formatting is inherited from the template layout."""
    paras = value if isinstance(value, list) else [value]
    tf = placeholder.text_frame
    tf.text = "\n".join(fill(p, values) for p in paras)
    if not isinstance(value, list):
        # a single line of text is not a list item: no hanging indent when it wraps
        for p in tf.paragraphs:
            p._p.get_or_add_pPr().set("marL", "0")
            p._p.get_or_add_pPr().set("indent", "0")


def build_pptx(content: dict, values: dict[str, str], template: Path, results: Path, charts_dir: Path,
               out: Path) -> int:
    from pptx import Presentation
    from pptx.util import Inches

    prs = Presentation(str(template))
    layouts = {layout.name: layout for layout in prs.slide_layouts}
    _drop_sample_slides(prs)
    count = 0
    for seg in content["segments"]:
        if "layout" not in seg:
            continue
        slide = prs.slides.add_slide(layouts[seg["layout"]])
        by_idx = {ph.placeholder_format.idx: ph for ph in slide.placeholders}
        for idx, value in seg["text"].items():
            _set_text(by_idx[int(idx)], value, values)
        for idx, ph in by_idx.items():
            if str(idx) not in seg["text"]:
                ph._element.getparent().remove(ph._element)
        chart = seg.get("chart")
        if chart:
            from charts import draw  # slides/charts.py
            png = draw(chart, results, charts_dir, content["chart_colors"])
            if chart.get("shrink_body") and 1 in by_idx:
                body = by_idx[1]
                body.width = Inches(chart["left_in"]) - body.left - Inches(0.2)
            slide.shapes.add_picture(str(png), Inches(chart["left_in"]), Inches(chart["top_in"]),
                                     width=Inches(chart["width_in"]))
        slide.notes_slide.notes_text_frame.text = fill(seg["say"], values)
        count += 1
    props = prs.core_properties
    props.title, props.author, props.last_modified_by = (content.get("title", "TriadBOM"),
                                                        content.get("author", "TriadBOM authors"),
                                                        content.get("author", "TriadBOM authors"))
    out.parent.mkdir(parents=True, exist_ok=True)
    prs.save(str(out))
    return count


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--content", type=Path, default=HERE / "content.json")
    ap.add_argument("--results", type=Path, default=ROOT / "results")
    ap.add_argument("--charts", type=Path, default=None, help="where chart PNGs are written (default from content.json)")
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--script-out", type=Path, default=None)
    ap.add_argument("--script-only", action="store_true")
    args = ap.parse_args(argv)
    content = json.loads(args.content.read_text(encoding="utf-8"))
    base = args.content.parent
    values = token_values(content, args.results, ROOT)
    script_out = args.script_out or (base / content["script"])
    script_out.parent.mkdir(parents=True, exist_ok=True)
    script_out.write_text(render_script(content, values), encoding="utf-8")
    rows = timeline(content, values)
    total = rows[-1]["start"] + rows[-1]["seconds"]
    print(f"script {script_out.name}: {_mmss(total)} estimated", file=sys.stderr)
    if total > content["max_seconds"]:
        print(f"narration too long: {total:.0f} s > {content['max_seconds']} s", file=sys.stderr)
        return 1
    if args.script_only:
        return 0
    charts_dir = args.charts or (base / content["charts"])
    n = build_pptx(content, values, base / content["template"], args.results, charts_dir,
                   args.out or (base / content["output"]))
    print(f"slides: {n}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
