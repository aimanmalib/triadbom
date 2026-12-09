"""Triad example: SBOM rules for single-file ESP32 images, seeded test documents, and one scan with S, C, A, X findings."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from tests.fixtures import make_esp32
from tests.model_fixtures import build_tflite, voice_payload, write_release
from triadbom import config, harness, i18n, report, scan, triad
from triadbom.declared import claims, cyclonedx
from triadbom.model import CONFIRMED, NEEDS_REVIEW, UNVERIFIABLE, Evidence
from triadbom.report_common import document_rows
from triadbom.rules import sbom_esp

ROOT = Path(__file__).resolve().parent.parent
IMAGE = Evidence("image", "voice.ota.bin", "sha256", "ab" * 32, "/voice.ota.bin", 0, "ab" * 32, "unpack")


def _doc(components: list[dict]) -> cyclonedx.DeclaredDoc:
    raw = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components}
    return cyclonedx.parse(raw, "test.cdx.json", "00" * 32)


def _input(hits: dict | None = None) -> sbom_esp.EspSbomInput:
    cfg = config.load("rules")
    esphome = Evidence("string", "esphome", "version", "2026.11.0", "/voice.ota.bin", 52, "ab" * 32, "binary-pattern")
    signatures = {"mbedtls": ["^mbedtls$"], "wolfssl": ["^wolfssl$"]}
    return sbom_esp.EspSbomInput(IMAGE, {"offset": 32, "idf_version": "v5.5.6"}, {"esphome.version": esphome},
                                 signatures, hits if hits is not None else {"mbedtls": IMAGE}, cfg)


def _lib(name: str, version: str = "", purl: bool = True) -> dict:
    out = {"type": "library", "name": name}
    if version:
        out["version"] = version
    if purl:
        out["purl"] = f"pkg:generic/{name}"
    return out


class EspSbomRuleTests(unittest.TestCase):
    def rules(self, components: list[dict], hits: dict | None = None) -> list[tuple[str, str, str]]:
        found = sbom_esp.check(_input(hits), [_doc(components)])
        return [(f.rule_id, f.verdict, f.params.get("component")) for f in found]

    def test_matching_versions_and_present_library_are_quiet(self):
        self.assertEqual(self.rules([_lib("esp-idf", "5.5.6"), _lib("esphome", "2026.11.0"), _lib("mbedtls")]), [])

    def test_header_version_mismatch_is_confirmed(self):
        self.assertEqual(self.rules([_lib("esp-idf", "v5.4.1")]), [("S3b", CONFIRMED, "esp-idf")])

    def test_string_version_mismatch_needs_review(self):
        self.assertEqual(self.rules([_lib("esphome", "2025.1.0")]), [("S3b", NEEDS_REVIEW, "esphome")])

    def test_known_library_without_signature_needs_review(self):
        self.assertEqual(self.rules([_lib("wolfssl")]), [("S2", NEEDS_REVIEW, "wolfssl")])
        self.assertEqual(self.rules([_lib("mbedtls")], hits={}), [("S2", NEEDS_REVIEW, "mbedtls")])

    def test_component_without_any_source_is_unverifiable(self):
        self.assertEqual(self.rules([_lib("lwip", "2.1.3")]), [("S2", UNVERIFIABLE, "lwip")])

    def test_missing_provenance_is_s7(self):
        self.assertEqual(self.rules([_lib("esp-idf", "5.5.6", purl=False)]), [("S7", CONFIRMED, "esp-idf")])

    def test_every_new_message_key_exists_in_both_languages(self):
        for lang in ("en", "ms"):
            data = json.loads((ROOT / "triadbom" / "i18n" / f"{lang}.json").read_text(encoding="utf-8"))
            for key in ("finding.S2.esp_no_signature", "finding.S2.esp_unverifiable", "finding.S3b.esp_version",
                        "report.seeded", "report.supplied", "bom.sbom", "bom.cbom", "bom.aibom"):
                self.assertIn(key, data, f"{lang}: {key}")


def _test_triad() -> dict:
    return {"device": "test-voice", "files": {"sbom": "t.sbom.cdx.json", "cbom": "t.cbom.cdx.json"},
            "platform_components": [
                {"name": "esp-idf", "app_desc": "idf_version", "purl": "pkg:github/espressif/esp-idf@{version}"},
                {"name": "esphome", "binary": "esphome.version", "purl": "pkg:pypi/esphome@{version}"}],
            "seeds": [
                {"id": "v", "bom": "sbom", "op": "set_version", "component": "esp-idf", "value": "v5.0.0", "expect": "S3b", "text": "t"},
                {"id": "p", "bom": "sbom", "op": "strip_provenance", "component": "esphome", "expect": "S7", "text": "t"},
                {"id": "r", "bom": "sbom", "op": "remove", "component": "tflite-micro", "expect": "X2", "text": "t"},
                {"id": "u", "bom": "sbom", "op": "add", "component": {"name": "lwip", "version": "2.1.3"}, "expect": "S2", "text": "t"},
                {"id": "d", "bom": "cbom", "op": "add_algorithm", "algorithm": "3des", "expect": "C4", "text": "t"}]}


class TriadExampleTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_one_scan_shows_three_documents_four_families_three_labels(self):
        aes = bytes.fromhex(next(c["hex"] for c in config.load("algorithms")["constants"] if c["algorithm"] == "aes"))
        model = build_tflite()
        image = self.tmp / "voice.ota.bin"
        image.write_bytes(make_esp32(payload=voice_payload([model]) + b"\0" * 8 + aes))
        release = write_release(self.tmp, {"okay_test": model})
        spec = _test_triad()
        seeded = triad.write_seeded(image, self.tmp / "seeded", spec)
        sbom_doc = json.loads(seeded[0].read_text())
        self.assertEqual(sbom_doc["metadata"]["properties"][0], {"name": cyclonedx.SEEDED_PROPERTY, "value": "true"})
        idf = next(c for c in sbom_doc["components"] if c["name"] == "esp-idf")
        self.assertEqual((idf["version"], idf["purl"]), ("v5.0.0", "pkg:github/espressif/esp-idf@v5.0.0"))

        result = json.loads(json.dumps(scan.scan(image, [*seeded, *release])))
        summary = triad.summarise(result, spec)
        self.assertEqual(set(summary["declared"]), {"sbom", "cbom", "aibom"})
        self.assertEqual(summary["declared"]["sbom"]["origin"], "seeded test document")
        self.assertEqual(summary["declared"]["aibom"]["origin"], "vendor-published")
        self.assertLessEqual({"S", "C", "A", "X"}, set(summary["families"]))
        self.assertEqual(summary["labels"], sorted([CONFIRMED, NEEDS_REVIEW, UNVERIFIABLE]))
        self.assertEqual([s["id"] for s in summary["seeds"] if not s["detected"]], [])

        msg = i18n.Messages("en")
        html, md = report.RENDERERS["html"](result, msg), report.RENDERERS["md"](result, msg)
        for text in (html, md):
            self.assertIn(msg("report.seeded"), text)
        self.assertIn('class="tag seeded"', html)
        self.assertIn(f'<span class="tag supplied">{msg("report.supplied")}</span>', html)  # the vendor AI-BOM

    def test_an_unseeded_document_is_not_labelled(self):
        rows = document_rows({"documents": [{"kind": "cyclonedx", "file": "a.json", "components": 3},
                                            {"kind": "model-manifest", "file": "m.json"}]})
        self.assertEqual(rows, [{"bom": "sbom", "seeded": False, "files": ["a.json"]},
                                {"bom": "aibom", "seeded": False, "files": ["m.json"]}])

    def test_unknown_seed_operation_fails_loudly(self):
        with self.assertRaises(ValueError):
            triad.apply_seed({"components": []}, {"op": "rename"}, config.load("algorithms"))


class CommittedTriadTests(unittest.TestCase):
    """The committed seeded documents and harness wiring (no network, no firmware)."""

    def test_committed_documents_are_marked_seeded_and_list_every_seed(self):
        spec = config.load("triad")
        for bom, name in spec["files"].items():
            path = triad.SEEDED_DIR / name
            doc = claims.load(path)
            self.assertTrue(doc.details.get("seeded"), name)
            raw = json.loads(path.read_text(encoding="utf-8"))
            listed = [p["value"].split(":", 1)[0] for p in raw["metadata"]["properties"] if p["name"] == "triadbom:seed"]
            self.assertEqual(listed, [s["id"] for s in spec["seeds"] if s["bom"] == bom])
        self.assertIn("seeded", (triad.SEEDED_DIR / "README.md").read_text(encoding="utf-8").lower())

    def test_harness_passes_the_seeded_documents_for_the_triad_device(self):
        device = next(d for d in harness.load_manifest()["devices"] if d["id"] == config.load("triad")["device"])
        args = harness.scan_args(device, Path("/cache"), Path("/out/scan.json"))
        for name in config.load("triad")["files"].values():
            self.assertIn(str(triad.SEEDED_DIR / name), args)

    def test_committed_triad_result_shows_the_track_example(self):
        path = ROOT / "results" / "triad_example.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(data["schema"], triad.SCHEMA)
        self.assertEqual(set(data["declared"]), {"sbom", "cbom", "aibom"})
        self.assertLessEqual({"S", "C", "A", "X"}, set(data["families"]))
        self.assertGreaterEqual(len(set(data["labels"])), 3)
        self.assertEqual(data["seeds_detected"], len(data["seeds"]))
        example = ROOT / "safeiot" / "4_analysis_output" / "triadbom" / "example" / data["device"] / "triad.json"
        self.assertEqual(json.loads(example.read_text(encoding="utf-8")), data)
        device = next(d for d in harness.load_manifest()["devices"] if d["id"] == data["device"])
        self.assertEqual(data["image_sha256"], device["image"]["sha256"])


if __name__ == "__main__":
    unittest.main()
