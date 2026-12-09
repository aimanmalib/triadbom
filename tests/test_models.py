"""AI model evidence: TFLite parsing, embedded-model discovery, size estimation, model files."""

import hashlib
import tempfile
import unittest
from pathlib import Path

from tests.model_fixtures import build_tflite
from triadbom import config
from triadbom.evidence import models


class TfliteTests(unittest.TestCase):
    def setUp(self):
        self.cfg = config.load("rules")["ai"]

    def test_parse_reports_structure(self):
        info = models.parse_tflite(build_tflite(ops=("CONV_2D", "LOGISTIC")), self.cfg)
        self.assertEqual(info["schema_version"], 3)
        self.assertEqual(info["subgraphs"], 1)
        self.assertEqual(info["operators"], ["CONV_2D", "LOGISTIC"])
        self.assertEqual(info["inputs"][0].shape, [1, 3, 40])
        self.assertEqual(info["inputs"][0].dtype, "INT8")
        self.assertEqual(info["inputs"][0].zero_point, [-128])
        self.assertEqual(info["outputs"][0].dtype, "UINT8")

    def test_size_estimate_is_exact_for_whole_models(self):
        for kw in ({}, {"subgraphs": 2}, {"payload": b"x" * 7}, {"description": "longer description"}):
            blob = build_tflite(**kw)
            self.assertEqual(models.parse_tflite(blob, self.cfg)["size"], len(blob), kw)

    def test_rejects_non_models(self):
        good = build_tflite()
        self.assertIsNone(models.parse_tflite(b"\0\0\0\0TFL3" + b"\xff" * 40, self.cfg))  # identifier only
        self.assertIsNone(models.parse_tflite(good[:4] + b"TFL2" + good[8:], self.cfg))  # wrong identifier
        self.assertIsNone(models.parse_tflite(build_tflite(version=2), self.cfg))  # wrong schema version
        self.assertIsNone(models.parse_tflite(build_tflite(subgraphs=0), self.cfg))  # no subgraph
        self.assertIsNone(models.parse_tflite(good[:len(good) // 2], self.cfg))  # truncated

    def test_embedded_models_found_with_offsets(self):
        a, b = build_tflite(), build_tflite(ops=("FULLY_CONNECTED",), payload=b"\x01" * 33)
        data = b"\x00" * 100 + b"noise TFL3 noise" + a + b"\x55" * 12 + b
        found = models.embedded_tflite(data, self.cfg, "/fw.bin")
        self.assertEqual([m.offset for m in found], [116, 116 + len(a) + 12])
        self.assertEqual([m.sha256 for m in found], [hashlib.sha256(a).hexdigest(), hashlib.sha256(b).hexdigest()])
        self.assertEqual({m.size_method for m in found}, {"estimated"})
        ev = found[0].evidence()
        self.assertEqual((ev.kind, ev.artifact_path, ev.offset), ("model", "/fw.bin", 116))

    def test_known_model_gives_exact_identity(self):
        a = build_tflite()
        found = models.embedded_tflite(b"\x00" * 8 + a, self.cfg, "/fw.bin", {hashlib.sha256(a).hexdigest(): a})
        self.assertEqual((found[0].size_method, found[0].size), ("exact", len(a)))

    def test_model_files_in_rootfs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "usr" / "share").mkdir(parents=True)
            (root / "usr" / "share" / "kws.tflite").write_bytes(build_tflite())
            (root / "usr" / "share" / "det.onnx").write_bytes(b"\x08\x07onnx")
            (root / "usr" / "share" / "notes.txt").write_text("x")
            parsed, other = models.scan_files(root, self.cfg)
        self.assertEqual([m.container for m in parsed], ["/usr/share/kws.tflite"])
        self.assertEqual([e.artifact_path for e in other], ["/usr/share/det.onnx"])


if __name__ == "__main__":
    unittest.main()
