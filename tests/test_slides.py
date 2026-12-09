"""P13 slides and narration script: generated from slides/content.json and results/ (no network, no LibreOffice)."""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SLIDES = ROOT / "slides"


def load(name: str):
    sys.path.insert(0, str(SLIDES))
    spec = importlib.util.spec_from_file_location(f"slides_{name}", SLIDES / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# Digits that are names, not measurements: rule IDs, format versions, the event and the five stage labels.
ALLOWED_LITERALS = re.compile(
    r"\b[SCAXP]\d[ab]?\b|\bF1\b|ESP32|SHA-256|CycloneDX 1\.6|Archer C7 v5|Hackathon 2026|Track 2"
    r"|\b[1-5] (?:Unpack|Extract|Normalise|Verify|Report)\b")


def _texts(content: dict):
    for seg in content["segments"]:
        yield seg["id"], seg["say"]
        if "screen" in seg:
            yield seg["id"], seg["screen"]
        for value in seg.get("text", {}).values():
            for t in value if isinstance(value, list) else [value]:
                yield seg["id"], t
        for t in seg.get("chart", {}).get("labels", {}).values():
            yield seg["id"], t


class SlideContentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load("build_slides")
        cls.content = json.loads((SLIDES / "content.json").read_text(encoding="utf-8"))
        cls.values = cls.mod.token_values(cls.content, ROOT / "results", ROOT)

    def test_every_token_resolves(self):
        for seg_id, text in _texts(self.content):
            filled = self.mod.fill(text, self.values)
            self.assertNotRegex(filled, r"\{\w+\}", seg_id)

    def test_unknown_token_is_an_error(self):
        with self.assertRaises(KeyError):
            self.mod.fill("{nNoSuchNumber}", self.values)

    def test_no_hand_typed_numbers(self):
        for seg_id, text in _texts(self.content):
            bare = ALLOWED_LITERALS.sub("", self.mod.TOKEN.sub("", text))
            self.assertNotRegex(bare, r"\d", f"{seg_id}: {text!r}")

    def test_numbers_follow_results(self):
        self.assertEqual(self.values["nRqTwoCases"], f"{json.loads((ROOT / 'results' / 'rq2_bench.json').read_text())['cases']:,}")
        self.assertNotIn("{,}", "".join(self.values.values()))

    def test_audit_image_breakdown_adds_up(self):
        def n(key):
            return int(self.values[key].replace(",", ""))
        self.assertEqual(n("nOwImages") + n("nRcDevices"), n("nImagesTotal"))
        audit = next(seg for seg in self.content["segments"] if seg["id"] == "audit")
        line = next(t for t in audit["text"]["1"] if "{nImagesTotal}" in t)
        for token in ("{nOwImages}", "{nOwRelease}", "{nRcDevices}", "{nRcOld}"):
            self.assertIn(token, line)
        self.assertNotIn("Voice PE", line)

    def test_presenter_comes_from_the_paper(self):
        self.assertEqual(self.values["presenter"], self.mod.presenter(ROOT / "paper" / "authors.tex"))
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "authors.tex"
            p.write_text("\\author{A. Person}\n")
            self.assertEqual(self.mod.presenter(p), "A. Person")

    def test_only_template_layouts_and_all_five_used(self):
        from pptx import Presentation
        names = {layout.name for layout in Presentation(str(SLIDES / "template.pptx")).slide_layouts}
        used = {seg["layout"] for seg in self.content["segments"] if "layout" in seg}
        self.assertLessEqual(used, names)
        self.assertEqual(len({n for n in used if n.startswith("SAFE-IoT")}), 5)

    def test_script_fits_the_limit_and_follows_the_timeline(self):
        rows = self.mod.timeline(self.content, self.values)
        total = rows[-1]["start"] + rows[-1]["seconds"]
        self.assertLessEqual(total, self.content["max_seconds"])
        self.assertLessEqual(self.content["max_seconds"], 300)
        starts = [r["start"] for r in rows]
        self.assertEqual(starts, sorted(starts))

    def test_timeline_scales_with_speaking_rate(self):
        slow = dict(self.content, words_per_minute=self.content["words_per_minute"] / 2)
        a = self.mod.timeline(self.content, self.values)[-1]
        b = self.mod.timeline(slow, self.values)[-1]
        self.assertGreater(b["start"], a["start"])

    def test_committed_script_is_current(self):
        script = (SLIDES / self.content["script"]).resolve()
        self.assertEqual(script.read_text(encoding="utf-8"), self.mod.render_script(self.content, self.values))

    def test_committed_slides_match_content(self):
        from pptx import Presentation
        prs = Presentation(str(SLIDES / self.content["output"]))
        segs = [s for s in self.content["segments"] if "layout" in s]
        self.assertEqual(len(prs.slides), len(segs))
        for slide, seg in zip(prs.slides, segs):
            self.assertEqual(slide.slide_layout.name, seg["layout"])
            shown = {ph.placeholder_format.idx: ph.text_frame.text for ph in slide.placeholders}
            for idx, value in seg["text"].items():
                want = "\n".join(self.mod.fill(t, self.values) for t in (value if isinstance(value, list) else [value]))
                self.assertEqual(shown[int(idx)].replace("\x0b", "\n"), want, seg["id"])
            self.assertEqual(slide.notes_slide.notes_text_frame.text, self.mod.fill(seg["say"], self.values))

    def test_build_drops_template_samples_and_empty_placeholders(self):
        from pptx import Presentation
        content = copy.deepcopy(self.content)
        for seg in content["segments"]:
            seg.pop("chart", None)  # charts need matplotlib (optional group); text and layout are the point here
        seg = next(s for s in content["segments"] if s.get("layout") == "SAFE-IoT — Section Divider")
        seg["text"].pop("2")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "deck.pptx"
            n = self.mod.build_pptx(content, self.values, SLIDES / "template.pptx", ROOT / "results",
                                    Path(tmp), out)
            prs = Presentation(str(out))
        self.assertEqual(n, len(prs.slides))
        text = " ".join(sh.text_frame.text for s in prs.slides for sh in s.shapes if sh.has_text_frame)
        for sample in ("Presentation title", "Section title", "key point", "supporting point"):
            self.assertNotIn(sample, text)
        divider = next(s for s in prs.slides if s.slide_layout.name == "SAFE-IoT — Section Divider")
        self.assertNotIn(2, {ph.placeholder_format.idx for ph in divider.placeholders})

    def test_single_line_text_has_no_hanging_indent(self):
        from pptx import Presentation
        prs = Presentation(str(SLIDES / self.content["output"]))
        cover = prs.slides[0]
        for ph in cover.placeholders:
            for p in ph.text_frame.paragraphs:
                self.assertEqual(p._p.get_or_add_pPr().get("indent"), "0")


class ChartDataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.charts = load("charts")

    def _results(self, tmp: str) -> Path:
        res = Path(tmp)
        (res / "rq1.json").write_text(json.dumps(
            {"openwrt": {"images": 4, "images_with_confirmed": {"S1": 3, "S2": 0}}}))
        (res / "rq3_baselines.json").write_text(json.dumps(
            {"triadbom": {"macro": {"recall": 0.9}},
             "baselines": {"x": {"macro_recall": 0.25}, "any": {"macro_recall": 0.5}}}))
        return res

    def test_rule_rows_follow_results_and_label_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            rows = self.charts.rq1_rule_rows(self._results(tmp), {"S2": "two", "S1": "one", "S9": "none"})
        self.assertEqual(rows, [("two", 0.0), ("one", 0.75), ("none", 0.0)])

    def test_recall_rows_follow_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            rows = self.charts.rq3_recall_rows(self._results(tmp), {"triadbom": "T", "x": "X", "any": "All"})
        self.assertEqual(rows, [("T", 0.9), ("X", 0.25), ("All", 0.5)])

    def test_unknown_chart_kind(self):
        with self.assertRaises(ValueError):
            self.charts.draw({"kind": "pie", "labels": {}}, ROOT / "results", ROOT, {})


if __name__ == "__main__":
    unittest.main()
