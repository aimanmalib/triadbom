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

    def test_hero_reports_counts_not_headline_f1(self):
        hero = self.gen.hero(self.v)
        self.assertNotRegex(hero, r"(?i)macro F1|(7|seven) existing tools")
        self.assertIn(f"{self.v['s1 images']} ({self.v['s1 images pct']}%)", hero)
        self.assertIn(f"on {self.v['ho bases']} images never used in development", hero)
        table = self.gen.numbers_table(self.v)
        self.assertIn(f"union of {self.v['rq3 tools']} existing tools and {self.v['rq3 scripts']} scripted", table)
        self.assertLessEqual(len(hero.split()), self.gen.HERO_MAX_WORDS, hero)

    def test_hero_claims_every_case_only_when_all_detected(self):
        v = dict(self.v, **{"ho detected": "1,050", "ho cases": "1,051"})
        self.assertNotIn("detects all", self.gen.hero(v))
        self.assertIn("detects 1,050 of 1,051", self.gen.hero(v))
        self.assertIn("detects all 7 seeded", self.gen.hero(dict(self.v, **{"ho detected": "7", "ho cases": "7"})))

    def test_hero_granularity_clause_follows_the_share(self):
        def hero(granularity, confirmed):
            return self.gen.hero(dict(self.v, **{"s1 granularity": granularity, "s1 confirmed": confirmed}))
        low = hero("1", "10")
        self.assertNotIn("one SBOM covers many devices", low)
        mid = hero("6", "10")
        self.assertIn("mostly because one SBOM covers many devices", mid)
        self.assertNotIn("almost all", mid)
        self.assertIn("almost all because one SBOM covers many devices", hero("2,486", "2,487"))
        bands = [b["min_share"] for b in self.gen.LEAD["granularity_bands"]]
        self.assertEqual(bands, sorted(bands, reverse=True), "bands must be checked from the highest share down")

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
