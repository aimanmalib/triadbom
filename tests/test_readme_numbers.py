"""README number blocks and submission-form answers are generated from results/ (no network, no TeX)."""

from __future__ import annotations

import importlib.util
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_gen():
    spec = importlib.util.spec_from_file_location("docs_gen_readme", ROOT / "docs" / "gen_readme.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ReadmeNumbersTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gen = load_gen()
        cls.v = cls.gen.values()

    def test_readme_blocks_match_results(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertEqual(text, self.gen.apply(text, self.gen.blocks(self.v)),
                         "README.md is stale: run uv run python docs/gen_readme.py")

    def test_form_matches_paper_and_results(self):
        self.assertEqual((ROOT / "docs" / "BORANG-HOTCRP.md").read_text(encoding="utf-8"), self.gen.form(self.v))

    def test_numbers_follow_the_results_files(self):
        bench = json.loads((ROOT / "results" / "rq2_bench.json").read_text(encoding="utf-8"))
        table = self.gen.numbers_table(self.v)
        self.assertIn(f"{bench['cases']:,} cases, {bench['operators']} operators", table)
        self.assertNotIn("{,}", table + self.gen.hero(self.v))

    def test_abstract_is_plain_text_within_limit(self):
        abstract = self.gen.paper_fields(self.v)["abstract"]
        self.assertLessEqual(len(abstract.split()), self.gen.ABSTRACT_MAX_WORDS)
        self.assertIsNone(re.search(r"[\\{}~]", abstract), abstract)

    def test_form_abstract_section_is_paste_ready(self):
        # The submission checker pulls the section titled exactly "## Abstract" and counts every word in it.
        text = self.gen.form(self.v)
        self.assertIn("\n## Abstract\n", text)
        body = text.split("\n## Abstract\n", 1)[1].split("\n## ", 1)[0].strip()
        self.assertEqual(body, self.gen.paper_fields(self.v)["abstract"].strip())
        self.assertLessEqual(len(body.split()), self.gen.ABSTRACT_MAX_WORDS)

    def test_hero_sentence_is_short(self):
        for sentence in re.split(r"(?<=[.;])\s+", self.gen.hero(self.v)):
            self.assertLessEqual(len(sentence.split()), 40, sentence)

    def test_missing_block_is_an_error(self):
        with self.assertRaises(SystemExit):
            self.gen.apply("no markers here", {"hero": "x"})

    def test_unknown_macro_is_an_error(self):
        with self.assertRaises(SystemExit):
            self.gen._latex_to_text(r"\nNoSuchNumber{} images", self.v)

    def test_readme_images_exist(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        for src in re.findall(r'<img src="(docs/[^"]+)"', text):
            self.assertTrue((ROOT / src).is_file(), src)


if __name__ == "__main__":
    unittest.main()
