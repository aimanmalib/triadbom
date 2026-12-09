"""End to end: ``triadbom scan`` on a synthetic squashfs image with a declared BOM and profiles.json."""

import hashlib
import json
import random
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.sbom_fixtures import default_bom, make_profiles, make_rootfs
from tests.test_cli import run
from triadbom import cli, i18n


class ScanTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def make_image(self) -> Path:
        root = make_rootfs(self.tmp / "src", "apk")
        image = self.tmp / "test-vendor_dev-squashfs-sysupgrade.bin"
        subprocess.run(["mksquashfs", str(root), str(image), "-noappend", "-all-root", "-quiet", "-no-progress"],
                       check=True, capture_output=True)
        return image

    def test_scan_writes_report(self):
        image = self.make_image()
        sha = hashlib.sha256(image.read_bytes()).hexdigest()
        bom, profiles = default_bom(self.tmp / "bom.json"), make_profiles(self.tmp / "profiles.json", sha)
        out = self.tmp / "scan.json"
        code, _, err = run("scan", str(image), "--bom", str(bom), "--bom", str(profiles), "-o", str(out))
        self.assertEqual(code, cli.EXIT_OK, err)
        text = out.read_text(encoding="utf-8")
        self.assertNotIn(str(self.tmp), text)  # no host paths leak into results
        report = json.loads(text)
        self.assertEqual(report["schema"], "triadbom.scan/1")
        self.assertEqual(report["image"]["image"], image.name)
        self.assertEqual(report["image"]["format"], "squashfs")
        self.assertEqual([d["kind"] for d in report["documents"]], ["cyclonedx", "profiles"])
        self.assertEqual(report["documents"][1]["profile"], "vendor_dev")
        self.assertEqual(report["evidence"]["package_db"]["packages"], 7)
        self.assertEqual(report["summary"]["findings"], len(report["findings"]))
        self.assertEqual(sum(report["summary"]["by_verdict"].values()), len(report["findings"]))
        self.assertTrue(all(f["evidence"] for f in report["findings"]))
        self.assertIn("S4", report["summary"]["by_rule"])
        self.assertIn(i18n.Messages("en")("scan.written", path=out, findings=len(report["findings"])), err)

    def test_unknown_image_is_unverifiable(self):
        blob = self.tmp / "blob.bin"
        blob.write_bytes(random.Random(1).randbytes(8192))
        code, stdout, _ = run("scan", str(blob), "--bom", str(default_bom(self.tmp / "bom.json")))
        self.assertEqual(code, cli.EXIT_OK)
        report = json.loads(stdout)
        image_findings = [(f["rule_id"], f["verdict"]) for f in report["findings"] if f["rule_id"][0] != "P"]
        self.assertEqual(image_findings, [("U0", "UNVERIFIABLE")])
        self.assertIn("P1", report["summary"]["by_rule"])  # the declared document is still checked
        self.assertEqual([c["file"] for c in report["compliance"]], ["bom.json"])
        self.assertEqual(report["image"]["format"], "unknown")

    def test_unsupported_document_is_an_input_error(self):
        image = self.make_image()
        bad = self.tmp / "spdx.json"
        bad.write_text(json.dumps({"spdxVersion": "SPDX-2.3"}))
        code, _, err = run("--lang", "ms", "scan", str(image), "--bom", str(bad))
        self.assertEqual(code, cli.EXIT_INPUT)
        self.assertIn("Dokumen isytihar tidak disokong", err)


if __name__ == "__main__":
    unittest.main()
