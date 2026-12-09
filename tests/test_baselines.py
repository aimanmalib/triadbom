"""Baseline adapters and scoring (RQ3): tool outputs are synthetic dicts, no tool binary or network is needed."""

from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from triadbom import config
from triadbom.bench import baseline_run as br
from triadbom.bench import baselines as bl
from triadbom.bench import mutate, synth
from tests import crypto_fixtures as cf
from tests.sbom_fixtures import make_rootfs

CFG = config.load("baselines")
BENCH = config.load("bench")


def doc(*components):
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": list(components)}


def lib(name, version="1.0-r1", lic="MIT"):
    return {"type": "library", "name": name, "version": version, "licenses": [{"expression": lic}]}


class ImageSignals(unittest.TestCase):
    def test_package_diff_classes(self):
        state = {"packages": {"a": ["1.0-r1", ["MIT"]], "b": ["2.0-r1", ["MIT"]], "c": ["1.0-r1", ["GPL-2.0"]],
                              "extra": ["1", []]}}
        declared = doc(lib("a"), lib("b"), lib("c"), lib("ghost"))
        got = bl.image_signals(state, declared)
        self.assertEqual(got, {("S1", "extra"), ("S3", "b"), ("S6", "c"), ("S2", "ghost")})

    def test_unknown_version_and_missing_licence_are_not_differences(self):
        state = {"packages": {"a": ["UNKNOWN", []]}}
        self.assertEqual(bl.image_signals(state, doc(lib("a", "9-r9", "GPL"))), set())

    def test_models_against_declared_hashes(self):
        state = {"models": ["a" * 16, "b" * 16]}
        d = doc({"type": "machine-learning-model", "name": "m", "hashes": [{"alg": "SHA-256", "content": "aaaa" * 16}]})
        self.assertEqual(bl.image_signals(state, d), {("A1", "b" * 16)})

    def test_merge_adds_injected_findings(self):
        a = {"packages": {"x": ["1", []]}, "signals": [["C5", "/a"]]}
        b = {"packages": {}, "signals": [["C2", "CN=y"]]}
        self.assertEqual(bl.merge(a, b), {"packages": {"x": ["1", []]}, "signals": [["C5", "/a"], ["C2", "CN=y"]]})


class ToolOutputs(unittest.TestCase):
    def test_cbomkit_certificate_key_and_weak_rsa(self):
        cbom = {"metadata": {"timestamp": "2026-12-09T00:00:00Z"}, "components": [
            {"name": "old.example", "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
                "subjectName": "old.example", "notValidAfter": "2025-01-01T00:00:00Z"}},
             "evidence": {"occurrences": [{"location": "etc/ssl/certs/old.pem"}]}},
            {"name": "RSA-1024", "cryptoProperties": {"assetType": "related-crypto-material",
                                                      "relatedCryptoMaterialProperties": {"type": "public-key", "size": 1024}},
             "evidence": {"occurrences": [{"location": "etc/ssl/certs/old.pem"}]}},
            {"name": "RSA-2048", "cryptoProperties": {"assetType": "related-crypto-material",
                                                      "relatedCryptoMaterialProperties": {"type": "public-key", "size": 2048}},
             "evidence": {"occurrences": [{"location": "etc/ok.pem"}]}},
            {"name": "ECDSA", "cryptoProperties": {"assetType": "related-crypto-material",
                                                   "relatedCryptoMaterialProperties": {"type": "private-key"}},
             "evidence": {"occurrences": [{"location": "etc/ssl/private/k.key"}]}}]}
        got = bl.cbomkit_signals(cbom, Path("/x"), CFG)
        self.assertEqual(sorted(map(tuple, got)), [("C2", "CN=old.example"), ("C3", "CN=old.example"),
                                                   ("C5", "/etc/ssl/private/k.key")])

    def test_sbomqs_features_below_full_score(self):
        rep = {"files": [{"comprehenssive": [{"features": [
            {"key": "comp_with_name", "score": 10}, {"key": "comp_with_version", "score": 5.34013},
            {"key": "x", "score": 0, "ignored": True}]}]}]}
        self.assertEqual(bl.sbomqs_signals(rep), {("sbomqs", "comp_with_version=5.34")})

    def test_ntia_missing_elements(self):
        rep = {"componentSuppliers": {"allProvided": False, "nonconformantComponents": ["a", "b"]},
               "componentVersions": {"allProvided": True, "nonconformantComponents": []},
               "timestampProvided": False, "authorNameProvided": True, "isNtiaConformant": False}
        self.assertEqual(bl.ntia_signals(rep), {("componentSuppliers", "a"), ("componentSuppliers", "b"),
                                                ("timestampProvided", "")})

    def test_ext_search_hashes_model_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "usr").mkdir()
            (root / "usr" / "m.tflite").write_bytes(b"model")
            (root / "usr" / "m.txt").write_bytes(b"text")
            self.assertEqual(bl.ext_state(root, CFG), {"models": [hashlib.sha256(b"model").hexdigest()[:16]]})

    @unittest.skipUnless(shutil.which("openssl"), "openssl CLI not installed")
    def test_openssl_scan_expired_weak_and_private_key(self):
        now = datetime.now(timezone.utc)
        ca, weak, strong, ec = (synth.new_key("rsa", 2048), synth.new_key("rsa", 1024), synth.new_key("rsa", 2048),
                                synth.new_key("ec"))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "old.pem").write_bytes(synth.pem(synth.cert("old.example", strong, now, "ca", ca, (-730, -365))))
            (root / "weak.pem").write_bytes(b"\x00junk\n" + synth.pem(synth.cert("weak.example", weak, now, "ca", ca)))
            (root / "ok.pem").write_bytes(synth.pem(synth.cert("ok.example", strong, now, "ca", ca)))
            (root / "k.key").write_bytes(synth.key_pem(ec))
            got = {tuple(s) for s in bl.openssl_state(root, CFG)["signals"]}
        self.assertEqual(got, {("C3", "CN=old.example"), ("C2", "CN=weak.example"), ("C5", "/k.key")})

    def test_available_lists_only_installed_tools(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"TRIADBOM_TOOLS": tmp}), \
                mock.patch.object(bl.shutil, "which", return_value=None):
            self.assertEqual(bl.available(CFG), ["ext_search"])


class Scoring(unittest.TestCase):
    def case(self, op, label):
        return mutate.Case("b", op, 0, label)

    def test_label_mode_collapses_s3_and_counts_false_positives(self):
        got = br.score(self.case("M3", ("S3b", "pkg")), {("S3", "pkg"), ("S1", "other")}, "label", BENCH, CFG)
        self.assertEqual(got, {"detected": True, "subject_hit": True, "fp": [["S1", "other"]]})

    def test_side_effect_classes_are_not_false_positives(self):
        got = br.score(self.case("M1", ("S1", "pkg")), {("S1", "pkg"), ("S4", "x->pkg")}, "label", BENCH, CFG)
        self.assertEqual(got["fp"], [])

    def test_wrong_subject_is_a_miss(self):
        got = br.score(self.case("E3", ("C5", "/etc/k.key")), {("C5", "/other.key")}, "label", BENCH, CFG)
        self.assertFalse(got["detected"])

    def test_flag_mode_detects_any_new_signal(self):
        got = br.score(self.case("M7", ("S7", "pkg")), {("componentSuppliers", "pkg")}, "flag", BENCH, CFG)
        self.assertEqual(got, {"detected": True, "subject_hit": True, "fp": []})
        self.assertFalse(br.score(self.case("M7", ("S7", "pkg")), set(), "flag", BENCH, CFG)["detected"])

    def test_aggregate_reports_uncovered_classes_at_zero(self):
        rows = [{"base": "b", "op": "M1", "k": 0, "label": ["S1", "p"], "detected": 1,
                 "by": {"syft_diff": {"detected": True, "subject_hit": True, "fp": [["S2", "q"]]},
                        "sbomqs": {"detected": False, "subject_hit": False, "fp": []}}},
                {"base": "b", "op": "E3", "k": 0, "label": ["C5", "/k"], "detected": 0,
                 "by": {"syft_diff": {"detected": False, "subject_hit": False, "fp": []},
                        "sbomqs": {"detected": False, "subject_hit": False, "fp": []}}}]
        rec = {"base": "b", "cases": rows, "control": {"syft_diff": {"S1": 3}}, "errors": {}}
        out = br.aggregate([rec], ["syft_diff", "sbomqs"], BENCH, CFG)
        syft = out["baselines"]["syft_diff"]
        self.assertEqual(syft["per_class"]["C5"]["recall"], 0.0)
        self.assertEqual(syft["classes_missed"], ["C5"])
        self.assertEqual(syft["macro_recall"], 0.5)
        self.assertEqual(syft["control_differences"], {"S1": 3})
        self.assertNotIn("precision", out["baselines"]["sbomqs"]["per_class"]["S1"])
        self.assertEqual(out["baselines"]["any"]["detected"], 1)


class Handler(unittest.TestCase):
    """The per-base handler on a synthetic root filesystem, with the baselines that need no external tool."""

    def test_injected_cases_keep_the_image_scanner_signals(self):
        # regression: the control signals of every baseline once overwrote the injected-case signals
        bench = dict(BENCH, samples=1)
        names = ["ext_search"] + (["openssl_certs"] if shutil.which("openssl") else [])
        with tempfile.TemporaryDirectory() as tmp:
            root = make_rootfs(Path(tmp) / "root")
            rec = br.on_rootfs(names, CFG)("synthetic", root, bench, mutate.Keys(BENCH), cf.NOW)
        got = {c["op"]: c["by"] for c in rec["cases"]}
        self.assertTrue(got["E4"]["ext_search"]["detected"])
        self.assertFalse(got["M1"]["ext_search"]["detected"])
        if "openssl_certs" in names:
            self.assertTrue(all(got[op]["openssl_certs"]["detected"] for op in ("E1", "E2", "E3")))
        self.assertEqual(rec["errors"], {})


if __name__ == "__main__":
    unittest.main()
