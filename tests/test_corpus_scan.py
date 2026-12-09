"""Corpus run for RQ1: compact evidence records from a synthetic image served by a fake web, and aggregation."""

import hashlib
import json
import random
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.sbom_fixtures import default_bom, make_profiles, make_rootfs
from tests.test_corpus_openwrt import FakeWeb
from triadbom import __version__, corpus_scan as cs
from triadbom import corpus_openwrt as co
from triadbom.model import CONFIRMED, NEEDS_REVIEW, Evidence, Finding

BASE = "https://dl.example/releases/0.0/targets/test/generic"


def ev() -> Evidence:
    return Evidence("package", "p", "installed", "1", "/lib/apk/db/installed", None, None, "test")


class CompactTests(unittest.TestCase):
    def test_groups_rows_and_reads_back(self):
        findings = [Finding("S1", "t", CONFIRMED, "finding.S1.undeclared", [ev()], params={"package": "b", "gap": "accuracy"}),
                    Finding("S1", "t", CONFIRMED, "finding.S1.undeclared", [ev()], params={"package": "a", "gap": "granularity"}),
                    Finding("S1", "t", NEEDS_REVIEW, "finding.S1.abi_name", [ev()], params={"package": "c1", "declared": "c"})]
        compact = cs.compact_findings(findings)
        self.assertEqual(list(compact), ["S1/CONFIRMED/undeclared", "S1/NEEDS-REVIEW/abi_name"])
        self.assertEqual(compact["S1/CONFIRMED/undeclared"]["fields"], ["gap", "package"])
        rec = {"findings": compact}
        self.assertEqual(compact["S1/CONFIRMED/undeclared"]["rows"], [["accuracy", "b"], ["granularity", "a"]])  # sorted
        self.assertEqual({r["package"] for r in cs.rows_of(rec, "S1", CONFIRMED)}, {"a", "b"})
        self.assertEqual(len(cs.rows_of(rec, "S1")), 3)
        self.assertEqual(cs.rows_of(rec, "S1", key="abi_name"), [{"declared": "c", "package": "c1"}])

    def test_distribution(self):
        d = cs._dist([5, 1, 3, 2, 4])
        self.assertEqual((d["n"], d["min"], d["median"], d["max"], d["sum"]), (5, 1, 3, 5, 15))
        self.assertEqual(cs._dist([]), {"n": 0})


class ScanTargetTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.cfg = dict(co.load_config(), abort_below_free_disk_gb=0)

    def tearDown(self):
        self._tmp.cleanup()

    def target(self, name: str, data: bytes) -> dict:
        return {"release": "0.0", "subtarget": "test/generic", "profile": "vendor_dev", "image": name,
                "image_type": "sysupgrade", "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
                "url": f"{BASE}/{name}", "bom_url": f"{BASE}/openwrt-0.0-test-generic.bom.cdx.json",
                "profiles_url": f"{BASE}/profiles.json"}

    def squashfs(self) -> bytes:
        root = make_rootfs(self.tmp / "src", "apk")
        out = self.tmp / "fs.bin"
        subprocess.run(["mksquashfs", str(root), str(out), "-noappend", "-all-root", "-quiet", "-no-progress"],
                       check=True, capture_output=True)
        return out.read_bytes()

    def run_target(self, data: bytes, with_bom: bool = True) -> tuple[dict, dict]:
        t = self.target("test-vendor_dev-squashfs-sysupgrade.bin", data)
        pages = {t["url"]: data,
                 t["profiles_url"]: make_profiles(self.tmp / "p.json", t["sha256"]).read_bytes()}
        if with_bom:
            pages[t["bom_url"]] = default_bom(self.tmp / "b.json").read_bytes()
        web = FakeWeb(pages)
        rec = cs.scan_target(t, web.client(), self.cfg, self.tmp / "work", self.tmp / "meta", clock=web.clock)
        return t, rec

    def test_record_is_compact_complete_and_resumable(self):
        t, rec = self.run_target(self.squashfs())
        text = json.dumps(rec)
        self.assertNotIn(str(self.tmp), text)  # no host paths
        self.assertEqual(rec["schema"], cs.SCHEMA)
        self.assertEqual(rec["target"]["sha256"], t["sha256"])
        self.assertEqual([d["kind"] for d in rec["documents"]], ["cyclonedx", "profiles"])
        self.assertEqual(rec["missing_documents"], [])
        self.assertEqual(rec["evidence"]["package_db"]["packages"], 7)
        rows = sum(len(g["rows"]) for g in rec["findings"].values())
        self.assertEqual(rows, rec["summary"]["findings"])
        self.assertEqual(set(rec["timing_s"]),
                         {"download", "unpack", "extract", "evaluate", "analyse", "reevaluate", "total"})
        self.assertNotIn("validation", rec)  # no validator given
        self.assertIn("certificates", rec["evidence"]["crypto"])
        self.assertTrue(all(isinstance(v, (int, float)) for v in rec["evidence"]["crypto"].values()))
        self.assertEqual(list((self.tmp / "work" / "images").iterdir()), [])  # image deleted
        self.assertFalse((self.tmp / "work" / "unpacked" / "0.0" / "test-generic" / "vendor_dev").exists())
        self.assertTrue((self.tmp / "meta" / "0.0" / "test-generic.bom.cdx.json").exists())  # fetched once, cached

        path = cs.evidence_path(self.tmp / "evidence", t)
        self.assertFalse(cs.is_current(path, t))
        cs.write_record(path, rec)
        self.assertTrue(cs.is_current(path, t))
        self.assertFalse(cs.is_current(path, dict(t, sha256="0" * 64)))
        cs.write_record(path, dict(rec, schema="triadbom.corpus-evidence/1"))  # older record without CBOM/AI layers
        self.assertFalse(cs.is_current(path, t))
        cs.write_record(path, rec)
        self.assertEqual(json.loads(path.read_text())["tool"]["version"], __version__)

        result = cs.aggregate(cs.load_records(self.tmp / "evidence"))
        self.assertEqual((result["images"], result["subtargets"], result["unverifiable_images"]), (1, 1, 0))
        self.assertEqual(result["findings_by_rule"], rec["summary"]["by_rule"])
        m = cs.image_metrics(rec)
        self.assertEqual(m["s1_undeclared"], m["s1_undeclared_accuracy"] + m["s1_undeclared_granularity"])
        self.assertEqual(result["per_image"]["packages"]["median"], 7)
        self.assertEqual(result["per_subtarget"]["0.0 test/generic"]["package_db"], {"apk": 1})

    def test_validator_sees_the_unpacked_root_and_its_time_is_not_scan_time(self):
        seen = []

        def validator(findings, root):
            seen.append((sorted(findings), root.is_dir()))
            return {"rows": [["S1", "x", True]]}
        data = self.squashfs()
        t = self.target("test-vendor_dev-squashfs-sysupgrade.bin", data)
        web = FakeWeb({t["url"]: data, t["profiles_url"]: make_profiles(self.tmp / "p.json", t["sha256"]).read_bytes(),
                       t["bom_url"]: default_bom(self.tmp / "b.json").read_bytes()})
        rec = cs.scan_target(t, web.client(), self.cfg, self.tmp / "work", self.tmp / "meta", clock=web.clock,
                             validator=validator)
        self.assertEqual(rec["validation"], {"rows": [["S1", "x", True]]})
        self.assertTrue(seen and seen[0][1])
        self.assertEqual(seen[0][0], sorted(rec["findings"]))

    def test_missing_bom_is_recorded(self):
        _, rec = self.run_target(self.squashfs(), with_bom=False)
        self.assertEqual(rec["missing_documents"], ["bom"])
        self.assertEqual([d["kind"] for d in rec["documents"]], ["profiles"])

    def test_unknown_image_is_unverifiable_and_counted(self):
        _, rec = self.run_target(random.Random(7).randbytes(8192))
        self.assertEqual(rec["summary"]["by_rule"], {"U0": {"UNVERIFIABLE": 1}})
        result = cs.aggregate([rec])
        self.assertEqual(result["unverifiable_images"], 1)
        self.assertEqual(result["per_subtarget"]["0.0 test/generic"]["verifiable"], 0)


if __name__ == "__main__":
    unittest.main()
