"""P12 paper tooling: numbers.tex generation and the PDF limit checker (no network, no TeX)."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import re
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAPER = ROOT / "paper"


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"paper_{name}", PAPER / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class NumbersTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gen = load("gen_numbers")
        cls.numbers = cls.gen.collect(ROOT / "results")
        cls.tex = cls.gen.render(cls.numbers)

    def test_macro_names_are_letters_only(self):
        self.assertEqual(self.gen.macro_name("rq2 macro f"), "nRqTwoMacroF")
        self.assertEqual(self.gen.macro_name("s3a confirmed"), "nSThreeAConfirmed")
        self.assertEqual(self.gen.macro_name("rq4 p95 s"), "nRqFourPNineFiveS")
        for name in re.findall(r"\\newcommand\{\\(\w+)\}", self.tex):
            self.assertRegex(name, r"^[A-Za-z]+$")

    def test_render_rejects_clashing_names(self):
        with self.assertRaises(ValueError):
            self.gen.render({"s 1": "1", "s1": "2"})

    def test_numbers_follow_results(self):
        rq2 = json.loads((ROOT / "results" / "rq2_bench.json").read_text())
        rq1 = json.loads((ROOT / "results" / "rq1.json").read_text())
        self.assertEqual(self.numbers["rq2 cases"], self.gen._int(rq2["cases"]))
        self.assertEqual(self.numbers["ow images"], self.gen._int(rq1["openwrt"]["images"]))
        corpus = json.loads((ROOT / "corpus" / "openwrt.json").read_text())
        self.assertEqual(self.numbers["ow max devices"], self.gen._int(corpus["max_devices_per_subtarget"]))
        self.assertEqual(self.gen._int(1051), "1{,}051")
        self.assertEqual(self.gen._pct(133, 152), "87.5")

    def test_every_number_macro_used_in_the_paper_is_defined(self):
        defined = set(re.findall(r"\\newcommand\{\\(\w+)\}", self.tex))
        sources = [PAPER / "main.tex", *sorted((PAPER / "sections").glob("*.tex"))]
        used = set()
        for path in sources:
            used |= set(re.findall(r"\\(n[A-Z][A-Za-z]*)", path.read_text(encoding="utf-8")))
        self.assertTrue(used, "paper uses no generated numbers")
        self.assertEqual(sorted(used - defined), [])

    def test_committed_numbers_tex_is_current(self):
        self.assertEqual((PAPER / "numbers.tex").read_text(encoding="utf-8"), self.tex)

    def test_corpus_and_project_numbers_follow_their_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "corpus").mkdir()
            (root / "corpus" / "openwrt.json").write_text(json.dumps({"max_devices_per_subtarget": 7}))
            (root / "pyproject.toml").write_text(
                '[project]\nrequires-python = ">=3.12"\ndependencies = ["a", "b"]\n')
            (root / "data").mkdir()
            (root / "data" / "baselines.json").write_text(json.dumps({"baselines": {
                "syft_diff": {"kind": "script"}, "ntia": {"kind": "tool"}}}))
            numbers = self.gen.collect(ROOT / "results", root)
        self.assertEqual(numbers["rq3 tools"], "1")
        self.assertEqual(numbers["rq3 scripts"], "1")
        self.assertEqual(numbers["ow max devices"], "7")
        self.assertEqual(numbers["runtime deps"], "2")
        self.assertEqual(numbers["python min"], "3.12")

    def test_paper_text_has_no_bare_host_or_count_literals(self):
        text = "\n".join(p.read_text(encoding="utf-8") for p in (PAPER / "sections").glob("*.tex"))
        self.assertNotRegex(text, r"\d+-core")
        self.assertNotRegex(text, r"up to \d+ devices")

    def test_abstract_claims_follow_results(self):
        """'detected every case' and 'no false positive' in the abstract must hold in rq2_bench.json,
        and the baseline count must be split into existing tools and scripts, never one 'established' total."""
        main = (PAPER / "main.tex").read_text(encoding="utf-8")
        abstract = main[main.index("\\begin{abstract}"):main.index("\\end{abstract}")]
        rq2 = json.loads((ROOT / "results" / "rq2_bench.json").read_text(encoding="utf-8"))
        if "every case" in abstract:
            self.assertEqual(rq2["detected"], rq2["cases"])
        if "no false positive" in abstract:
            self.assertEqual(rq2["control"]["fpr"], 0.0)
        sources = [main] + [p.read_text(encoding="utf-8") for p in (PAPER / "sections").glob("*.tex")]
        for text in sources:
            self.assertNotIn("none checks whether", text)
            self.assertNotRegex(text, r"RqThreeBaselines\}?\{?\}? established")
        self.assertIn("\\nRqThreeScriptsWord", abstract)

    def test_main_writes_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "numbers.tex"
            self.assertEqual(self.gen.main(["--results", str(ROOT / "results"), "--out", str(out)]), 0)
            self.assertIn("\\newcommand{\\nRqTwoCases}", out.read_text())

    def test_paper_sources_carry_no_home_paths_or_placeholders(self):
        for path in [*PAPER.glob("*.tex"), *(PAPER / "sections").glob("*.tex"), PAPER / "refs.bib"]:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("/home/", text, path.name)
            self.assertNotRegex(text, r"\bTBD\b|\bTODO\b", path.name)


class CheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.check = load("check")

    def test_body_pages_ends_where_references_start(self):
        texts = ["intro", "design", "eval\nREFERENCES\n[1] x", "appendix"]
        self.assertEqual(self.check.body_pages(texts), 3)

    def test_references_opening_a_page_end_the_body_on_the_previous_page(self):
        texts = ["a", "b", "REFERENCES\n[1] x", "c"]
        self.assertEqual(self.check.body_pages(texts), 2)

    def test_running_head_above_references_does_not_count_as_body(self):
        texts = ["Title\nabstract", "Author\nb", "Title\nc", "Author\nREFERENCES\n[1] x"]
        self.assertEqual(self.check.body_pages(texts), 3)
        self.assertEqual(self.check.body_pages(["Title\na", "Author\nb", "Author\nc\nREFERENCES"]), 3)

    def test_no_reference_heading_counts_whole_document(self):
        self.assertEqual(self.check.body_pages(["a", "b"]), 2)

    def test_font_embedding(self):
        from pypdf.generic import ArrayObject, DictionaryObject, NameObject

        def font(subtype, embedded):
            desc = DictionaryObject()
            if embedded:
                desc[NameObject("/FontFile2")] = NameObject("/x")
            f = DictionaryObject({NameObject("/Subtype"): NameObject(subtype),
                                  NameObject("/FontDescriptor"): desc})
            return f

        self.assertTrue(self.check._embedded(font("/Type1", True)))
        self.assertFalse(self.check._embedded(font("/Type1", False)))
        self.assertTrue(self.check._embedded(DictionaryObject({NameObject("/Subtype"): NameObject("/Type3")})))
        type0 = DictionaryObject({NameObject("/Subtype"): NameObject("/Type0"),
                                  NameObject("/DescendantFonts"): ArrayObject([font("/CIDFontType2", False)])})
        self.assertFalse(self.check._embedded(type0))

    def test_check_on_a_blank_pdf(self):
        from pypdf import PdfWriter

        with tempfile.TemporaryDirectory() as tmp:
            pdf = Path(tmp) / "blank.pdf"
            writer = PdfWriter()
            for _ in range(8):
                writer.add_blank_page(width=612, height=792)
            buf = io.BytesIO()
            writer.write(buf)
            pdf.write_bytes(buf.getvalue())
            result = self.check.check(pdf)
            self.assertEqual(result["total_pages"], 8)
            self.assertEqual(result["body_pages"], 8)
            self.assertTrue(result["fonts_embedded"])
            self.assertEqual(result["tbd"], 0)
            self.assertFalse(result["ok"])  # over both page limits
            out = Path(tmp) / "check.json"
            self.assertEqual(self.check.main(["--pdf", str(pdf), "--out", str(out)]), 1)
            self.assertEqual(json.loads(out.read_text())["total_pages"], 8)

    def test_committed_paper_check_passes(self):
        result = json.loads((ROOT / "results" / "paper_check.json").read_text())
        pdf = PAPER / result["pdf"]
        # The record must describe the PDF that is committed, not an older build.
        self.assertEqual(result["sha256"], hashlib.sha256(pdf.read_bytes()).hexdigest())
        self.assertTrue(result["ok"])
        self.assertLessEqual(result["body_pages"], 5)
        self.assertLessEqual(result["total_pages"], 7)


if __name__ == "__main__":
    unittest.main()
