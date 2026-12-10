import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load():
    spec = importlib.util.spec_from_file_location("redteam", ROOT / "experiments" / "redteam.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def finding(severity, status, resolution="done"):
    return {"id": "RT1", "severity": severity, "status": status, "resolution": resolution}


class RedTeamTest(unittest.TestCase):
    def setUp(self):
        self.rt = load()
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "docs").mkdir()
        (self.root / "README.md").write_text("[ok](LICENSE) [web](https://example.org) [a](#top)\n")
        (self.root / "LICENSE").write_text("MIT\n")

    def tearDown(self):
        self.tmp.cleanup()

    def test_clean_tree_has_no_open_material(self):
        result = self.rt.build(self.root, {"reviewed": {}, "findings": [finding("material", "fixed")]})
        self.assertEqual(result["open_material"], 0)
        self.assertEqual(result["counts"]["fixed"], 1)

    def test_open_material_finding_counts(self):
        result = self.rt.build(self.root, {"reviewed": {}, "findings": [finding("material", "open"),
                                                                         finding("minor", "open")]})
        self.assertEqual(result["open_material"], 1)

    def test_broken_link_and_placeholder_count(self):
        (self.root / "README.md").write_text("[gone](docs/missing.md)\nScore: TBD\n")
        result = self.rt.build(self.root, {"reviewed": {}, "findings": []})
        self.assertEqual(result["checks"]["broken_relative_links"], [{"doc": "README.md", "target": "docs/missing.md"}])
        self.assertEqual(result["checks"]["placeholders"][0]["text"], "TBD")
        self.assertEqual(result["open_material"], 2)

    def test_closed_finding_needs_a_resolution(self):
        with self.assertRaises(ValueError):
            self.rt.build(self.root, {"reviewed": {}, "findings": [finding("material", "fixed", resolution="")]})

    def test_committed_record_is_current(self):
        committed = ROOT / "results" / "redteam.json"
        if not committed.exists():
            self.skipTest("no red-team record yet")
        findings = json.loads((ROOT / "data" / "redteam_findings.json").read_text(encoding="utf-8"))
        result = self.rt.build(ROOT, findings)
        self.assertEqual(json.loads(committed.read_text(encoding="utf-8")), json.loads(json.dumps(result)))
        self.assertEqual(result["open_material"], 0)


if __name__ == "__main__":
    unittest.main()
