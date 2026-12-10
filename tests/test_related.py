"""Concurrent Track 2 entries table: data shape, generated outputs and README block (no network, no TeX)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAPER = ROOT / "paper"


def load_gen():
    spec = importlib.util.spec_from_file_location("paper_gen_related", PAPER / "gen_related.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class RelatedEntriesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gen = load_gen()
        cls.data = cls.gen.load()
        cls.own = cls.gen.own_row(ROOT / "results")

    def test_every_entry_is_sourced(self):
        self.assertGreaterEqual(len(self.data["entries"]), 5)
        for e in self.data["entries"]:
            self.assertTrue(e["url"].startswith("https://github.com/" + e["repo"]))
            self.assertRegex(e["readme_sha256"], r"^[0-9a-f]{64}$")
            self.assertTrue(all(len(q) >= 15 for q in e["quotes"]))
        for x in self.data["excluded"]:
            self.assertTrue(x["reason"])

    def _load_variant(self, entry_index, **changes):
        bad = json.loads(json.dumps(self.data))
        bad["entries"][entry_index].update(changes)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "r.json"
            path.write_text(json.dumps(bad))
            return self.gen.load(path)

    def test_case_count_must_match_quotes(self):
        quoted = self.data["entries"][0]["quotes"]
        with self.assertRaisesRegex(ValueError, "is '--' but a quote states"):
            self._load_variant(0, labelled_cases="--")
        with self.assertRaisesRegex(ValueError, "not a case count"):
            self._load_variant(0, labelled_cases="99")
        with self.assertRaisesRegex(ValueError, "is '--' but a quote states"):
            self._load_variant(0, labelled_cases="--", quotes=quoted + ["On the fixed 12-case set, it matches"])

    def test_practice_flags_need_a_quote(self):
        """A 'yes' in the signed-reference / held-out / manual-label columns must cite one of the entry's quotes."""
        with self.assertRaisesRegex(ValueError, "signed_ref is 'yes' but"):
            self._load_variant(0, signed_ref="yes", flag_quotes={})
        with self.assertRaisesRegex(ValueError, "must be 'yes' or '--'"):
            self._load_variant(0, held_out="partly")
        quote = self.data["entries"][0]["quotes"][0]
        self._load_variant(0, manual_labels="yes", flag_quotes={"manual_labels": quote})

    def test_table_has_at_least_ten_entries_and_an_inclusion_rule(self):
        self.assertGreaterEqual(len(self.data["entries"]), 10)
        self.assertRegex(self.data["inclusion"], r"\d{4}-\d{2}-\d{2}")
        tex = self.gen.render_tex(self.data, self.own)
        self.assertEqual(tex.count("\\checkmark"),
                         sum(e[f] == "yes" for e in self.data["entries"] for f in self.gen.FLAGS)
                         + sum(self.own[f] == "yes" for f in self.gen.FLAGS))

    def test_counts_are_numbers_or_not_stated(self):
        bad = json.loads(json.dumps(self.data))
        bad["entries"][0]["public_images"] = "about 12"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "r.json"
            path.write_text(json.dumps(bad))
            with self.assertRaises(ValueError):
                self.gen.load(path)

    def test_own_row_follows_results(self):
        rq1 = json.loads((ROOT / "results" / "rq1.json").read_text())
        bench = json.loads((ROOT / "results" / "rq2_bench.json").read_text())
        self.assertEqual(self.own["labelled_cases"], f"{bench['cases']:,}")
        self.assertGreater(int(self.own["public_images"].replace(",", "")), rq1["images"])

    def test_own_held_out_flag_follows_the_result_file(self):
        frozen = json.loads((ROOT / "results" / "rq2_heldout.json").read_text())["frozen"]
        want = "yes" if frozen["commit"] and frozen["changed_since_tag"] == [] else "--"
        self.assertEqual(self.own["held_out"], want)

    def test_own_signed_reference_flag_follows_the_index_lock(self):
        want = "yes" if self.gen.signed_reference() else "--"
        self.assertEqual(self.own["signed_ref"], want)
        with tempfile.TemporaryDirectory() as tmp:
            lock = Path(tmp) / "lock.json"
            entry = {"feed": "base", "signed": {"status": "verified", "matches": True}}
            lock.write_text(json.dumps({"indexes": {"r/a": [entry]}}))
            self.assertTrue(self.gen.signed_reference(lock))
            entry["signed"]["matches"] = False
            lock.write_text(json.dumps({"indexes": {"r/a": [entry]}}))
            self.assertFalse(self.gen.signed_reference(lock))
            lock.write_text(json.dumps({"indexes": {}}))
            self.assertFalse(self.gen.signed_reference(lock))

    def test_committed_outputs_are_current(self):
        self.assertEqual((PAPER / "related_entries.tex").read_text(encoding="utf-8"),
                         self.gen.render_tex(self.data, self.own))
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(self.gen.render_md(self.data, self.own), readme)

    def test_tex_escapes_dashes_and_thousands(self):
        tex = self.gen.render_tex(self.data, self.own)
        self.assertIn("\\newcommand{\\relatedRows}", tex)
        self.assertNotRegex(tex, r"\d,\d")
        self.assertNotRegex(tex, r"(?<!-)--(?!\{\})")

    def test_replace_block_needs_markers(self):
        with self.assertRaises(ValueError):
            self.gen.replace_block("no markers", "x")
        text = f"a\n{self.gen.START}\nold\n{self.gen.END}\nb"
        self.assertEqual(self.gen.replace_block(text, "NEW"), "a\nNEW\nb")

    def test_verify_readmes_reports_changes_and_missing_quotes(self):
        entry = {"repo": "o/r", "readme_sha256": "", "quotes": ["present  quote", "absent quote"]}
        with tempfile.TemporaryDirectory() as tmp:
            raw = b"a present\nquote here"
            (Path(tmp) / "o_r.md").write_bytes(raw)
            problems = self.gen.verify_readmes({"entries": [entry]}, Path(tmp))
            self.assertEqual(len(problems), 2)
            entry["readme_sha256"] = hashlib.sha256(raw).hexdigest()
            entry["quotes"] = ["present quote"]
            self.assertEqual(self.gen.verify_readmes({"entries": [entry]}, Path(tmp)), [])


if __name__ == "__main__":
    unittest.main()
