"""AI-BOM rules A1-A3, DOC1 and cross-BOM X2/X3 end to end on a synthetic ESPHome-like release."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from tests.fixtures import make_esp32
from tests.model_fixtures import build_elf, build_tflite, voice_payload, write_release
from triadbom import scan
from triadbom.declared import esphome
from triadbom.rules.aibom import version_key


def rules(report: dict, rule: str, verdict: str | None = None) -> list[dict]:
    return [f for f in report["findings"] if f["rule_id"] == rule and (verdict is None or f["verdict"] == verdict)]


class AiRuleTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.kws = build_tflite(ops=("CONV_2D", "FULLY_CONNECTED"))
        self.vad = build_tflite(ops=("CONV_2D",), payload=b"\x02" * 40)

    def tearDown(self):
        self._tmp.cleanup()

    def image(self, models, elf: bytes | None = None, **kw) -> Path:
        sha = hashlib.sha256(elf).digest() if elf else bytes(range(32))
        path = self.tmp / "voice.ota.bin"
        path.write_bytes(make_esp32(payload=voice_payload(models, **kw), elf_sha256=sha))
        return path

    def run_scan(self, image: Path, docs, elf: bytes | None = None, **kw) -> dict:
        elf_path = None
        if elf is not None:
            elf_path = self.tmp / "voice.elf"
            elf_path.write_bytes(elf)
        report = scan.scan(image, docs, elf_path=elf_path, **kw)
        json.dumps(report, default=str)  # serialisable
        self.assertNotIn(str(self.tmp), json.dumps(report, default=str))
        return report

    def test_declared_models_match(self):
        image = self.image([self.kws, self.vad])
        report = self.run_scan(image, write_release(self.tmp, {"kws": self.kws, "vad": self.vad}))
        models = report["evidence"]["models"]
        self.assertEqual([m["declared_as"] for m in models], ["kws", "vad"])
        self.assertEqual({m["size_method"] for m in models}, {"exact"})
        self.assertEqual(rules(report, "A1"), [])
        self.assertEqual(rules(report, "X3"), [])
        self.assertEqual(rules(report, "DOC1"), [])
        self.assertEqual(len(rules(report, "A3", "NEEDS-REVIEW")), 1)  # stripped image, no ELF
        a2 = rules(report, "A2", "CONFIRMED")
        self.assertEqual(len(a2), 2)
        self.assertIn("license", a2[0]["params"]["fields"])
        self.assertNotIn("supplier", a2[0]["params"]["fields"])  # "author" is present
        self.assertEqual(rules(report, "X2", "CONFIRMED")[0]["params"]["sbom_documents"], 0)

    def test_undeclared_model_and_hash_mismatch(self):
        other = build_tflite(ops=("LOGISTIC",), payload=b"\x09" * 20)
        image = self.image([self.kws, other])
        report = self.run_scan(image, write_release(self.tmp, {"kws": self.kws, "vad": self.vad}))
        a1 = rules(report, "A1", "CONFIRMED")
        self.assertEqual(len(a1), 1)
        self.assertEqual(a1[0]["evidence"][0]["sha256"], hashlib.sha256(other).hexdigest())
        x3 = rules(report, "X3", "CONFIRMED")
        self.assertEqual([f["params"]["model"] for f in x3], ["vad"])

    def test_no_models_is_none_found(self):
        report = self.run_scan(self.image([], runtime=False), [])
        self.assertEqual([f["verdict"] for f in rules(report, "A1")], ["NONE-FOUND"])
        self.assertEqual(rules(report, "X2"), [])

    def test_repo_level_license_needs_review(self):
        image = self.image([self.kws])
        docs = write_release(self.tmp, {"kws": self.kws})
        report = self.run_scan(image, docs, licenses={"kws.json": "Apache-2.0"})
        review = rules(report, "A2", "NEEDS-REVIEW")
        self.assertEqual(review[0]["params"]["repo_license"], "Apache-2.0")
        self.assertNotIn("license", rules(report, "A2", "CONFIRMED")[0]["params"]["fields"])

    def test_complete_model_card_has_no_a2(self):
        image = self.image([self.kws])
        card = {"license": "Apache-2.0", "training_data": "x", "intended_use": "x", "metrics": {"far": 0.1},
                "sha256": hashlib.sha256(self.kws).hexdigest()}
        report = self.run_scan(image, write_release(self.tmp, {"kws": self.kws}, extra_manifest=card))
        self.assertEqual(rules(report, "A2"), [])

    def test_documentation_claims(self):
        image = self.image([self.kws], esphome="2026.11.0b4", project="26.11.1")
        docs = write_release(self.tmp, {"kws": self.kws}, ota_sha256="0" * 64,
                             notes="* Update ESPHome to 2026.9.0 by someone")
        report = self.run_scan(image, docs)
        doc1 = {f["message_key"]: f for f in rules(report, "DOC1")}
        self.assertEqual(doc1["finding.DOC1.hash"]["verdict"], "CONFIRMED")
        self.assertEqual(doc1["finding.DOC1.version"]["params"], {"declared": "26.11.0", "found": "26.11.1"})
        self.assertEqual(doc1["finding.DOC1.notes_version"]["verdict"], "NEEDS-REVIEW")
        self.assertEqual(doc1["finding.DOC1.notes_version"]["params"]["declared"], "2026.9.0")

    def test_matching_hash_and_notes_raise_nothing(self):
        image = self.image([self.kws], esphome="2026.11.0", project="26.11.0")
        sha = hashlib.sha256(image.read_bytes()).hexdigest()
        report = self.run_scan(image, write_release(self.tmp, {"kws": self.kws}, ota_sha256=sha))
        self.assertEqual(rules(report, "DOC1"), [])

    def test_bound_elf_kernels(self):
        elf = build_elf(["_ZN6tflite16Register_CONV_2DEv", "main"])
        image = self.image([self.kws, self.vad], elf=elf)
        report = self.run_scan(image, write_release(self.tmp, {"kws": self.kws, "vad": self.vad}), elf=elf)
        self.assertTrue(report["evidence"]["elf"]["bound"])
        a3 = rules(report, "A3")
        self.assertEqual([(f["verdict"], f["params"]["model"], f["params"]["operators"]) for f in a3],
                         [("CONFIRMED", "kws", "FULLY_CONNECTED")])

    def test_unbound_elf_is_ignored(self):
        elf = build_elf(["_ZN6tflite16Register_CONV_2DEv"])
        image = self.image([self.kws])  # descriptor names a different ELF hash
        report = self.run_scan(image, write_release(self.tmp, {"kws": self.kws}), elf=elf)
        self.assertFalse(report["evidence"]["elf"]["bound"])
        self.assertEqual(rules(report, "A3")[0]["message_key"], "finding.A3.no_symbols")

    def test_model_newer_than_runtime(self):
        image = self.image([self.kws], esphome="2024.6.0")
        report = self.run_scan(image, write_release(self.tmp, {"kws": self.kws}, min_esphome="2024.7.0"))
        self.assertEqual(rules(report, "A3", "CONFIRMED")[0]["message_key"], "finding.A3.runtime_too_old")

    def test_runtime_declared_in_sbom_clears_x2(self):
        image = self.image([self.kws])
        bom = self.tmp / "sbom.cdx.json"
        bom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6",
                                   "components": [{"type": "library", "name": "esp-tflite-micro", "version": "1.3"}]}))
        report = self.run_scan(image, write_release(self.tmp, {"kws": self.kws}) + [bom])
        self.assertEqual(rules(report, "X2"), [])

    def test_declared_model_without_file_is_unverifiable(self):
        image = self.image([self.kws])
        docs = write_release(self.tmp, {"kws": self.kws})
        (self.tmp / "models" / "kws" / "kws.tflite").unlink()
        report = self.run_scan(image, docs)
        self.assertEqual(rules(report, "X3")[0]["verdict"], "UNVERIFIABLE")


class EsphomeDocTests(unittest.TestCase):
    def test_yaml_models_and_vad(self):
        text = "\n".join([
            "esphome:", "  name: x", "  min_version: 2026.5.0 # comment", "micro_wake_word:", "  id: mww",
            "  models:", "    - model: https://example.org/a/okay.json", "      id: okay",
            "    - model: hey_jarvis", "    - model: stop", "      id: stop", "      internal: true",
            "  vad:", "  on_wake_word_detected:", "    - delay: 1s", "logger:", "  level: DEBUG"])
        models, min_version = esphome.parse_yaml(text)
        self.assertEqual(min_version, "2026.5.0")
        self.assertEqual([m["id"] for m in models], ["okay", "hey_jarvis", "stop", "vad"])
        self.assertEqual(models[2]["internal"], "true")

    def test_yaml_without_models(self):
        self.assertEqual(esphome.parse_yaml("esphome:\n  name: x\n"), ([], ""))

    def test_version_order(self):
        self.assertLess(version_key("2026.11.0b4"), version_key("2026.11.0"))
        self.assertLess(version_key("2024.7.0"), version_key("2026.6.0"))
        self.assertEqual(version_key("2026.6"), version_key("2026.6.0"))


if __name__ == "__main__":
    unittest.main()
