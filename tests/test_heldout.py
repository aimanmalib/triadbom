"""Held-out evaluation: base selection, Wilson intervals, error lists and the manual re-check of real findings."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from tests import crypto_fixtures as cf
from tests.sbom_fixtures import make_elf
from triadbom import config
from triadbom.bench import heldout, manual

NOW = datetime(2026, 12, 10, tzinfo=timezone.utc)
TOOLS = all(shutil.which(t) for t in ("bash", "jq", "openssl", "grep", "sed", "readelf"))


def _profiles(ids: list[str]) -> dict:
    return {"default_packages": ["base-files"],
            "profiles": {i: {"device_packages": [], "images": [{"type": "sysupgrade", "filesystem": "squashfs",
                                                                "name": f"{i}.bin", "sha256": "a" * 64}]}
                         for i in ids}}


class TestSelection(unittest.TestCase):
    def test_pick_is_deterministic_and_skips_development_profiles(self):
        ids = [f"dev{i}" for i in range(9)]
        a = heldout.pick_profiles(ids, 7, "ath79/generic", {"dev3"}, 2)
        self.assertEqual(a, heldout.pick_profiles(list(reversed(ids)), 7, "ath79/generic", {"dev3"}, 2))
        self.assertEqual(len(set(a)), 2)
        self.assertNotIn("dev3", a)
        self.assertNotEqual(a, heldout.pick_profiles(ids, 8, "ath79/generic", {"dev3"}, 2))
        self.assertEqual(heldout.pick_profiles(["dev3"], 7, "x", {"dev3"}, 2), [])

    def test_targets_one_per_subtarget_and_missing_listed(self):
        ocfg = dict(config.load("heldout"), subtargets=["a/b", "c/d", "e/f"], base_url="https://example.invalid",
                    max_devices_per_subtarget=15,
                    image_preference=[{"type": "sysupgrade", "filesystem": "squashfs"}])
        hcfg = {"seed": 1, "openwrt": {"release": "1.0", "per_subtarget": 2}}
        dev = {"targets": [{"subtarget": "c/d", "profile": "only"}]}
        docs = {"a/b": _profiles(["p1", "p2", "p3"]), "c/d": _profiles(["only"])}
        targets, missing = heldout.openwrt_targets(ocfg, hcfg, dev, lambda rel, sub: docs.get(sub))
        self.assertEqual([t["subtarget"] for t in targets], ["a/b", "a/b"])
        self.assertEqual(missing, ["c/d", "e/f"])


class TestSummary(unittest.TestCase):
    def test_wilson_known_values(self):
        self.assertEqual(heldout.wilson(10, 10, 1.96), [0.7225, 1.0])
        self.assertEqual(heldout.wilson(0, 10, 1.96), [0.0, 0.2775])
        self.assertEqual(heldout.wilson(5, 10, 1.96), [0.2366, 0.7634])
        self.assertIsNone(heldout.wilson(0, 0, 1.96))

    def test_every_miss_and_false_positive_is_listed(self):
        bench = config.load("bench")
        cases = [{"base": "b", "op": "M1", "k": 0, "label": ["S1", "x"], "detected": True, "verdict": "CONFIRMED",
                  "fp": []},
                 {"base": "b", "op": "M1", "k": 1, "label": ["S1", "y"], "detected": False, "verdict": None,
                  "fp": [["S2", "z"]]}]
        rec = [{"base": "b", "cases": cases, "control": {"base": "b", "findings": {}, "confirmed": {}}}]
        out = heldout.summarise(rec, bench, {"seed": 3, "z": 1.96}, {"tag": "t"}, None)
        self.assertEqual(out["errors"]["missed"], [{"base": "b", "op": "M1", "k": 1, "label": ["S1", "y"]}])
        self.assertEqual(out["errors"]["false_positives"][0]["fp"], ["S2", "z"])
        self.assertEqual((out["micro"]["tp"], out["micro"]["fn"], out["micro"]["fp"]), (1, 1, 1))
        self.assertEqual(out["per_class"]["S1"]["recall_ci"], heldout.wilson(1, 2, 1.96))
        self.assertEqual(out["control"]["fpr_ci"], heldout.wilson(0, 1, 1.96))


class TestSample(unittest.TestCase):
    def test_round_robin_over_kinds_and_capped(self):
        rec = [{"base": "b", "vendor": {"findings": {
            "S4/CONFIRMED/missing_edge": {"fields": ["component"], "rows": [[f"c{i}"] for i in range(50)]},
            "C4/CONFIRMED/no_cbom": {"fields": ["documents"], "rows": [[2]]},
            "A1/NONE-FOUND/none_found": {"fields": ["declared"], "rows": [[0]]}}}}]
        checks = config.load("heldout")["manual"]["checks"]
        items = manual.pool(rec, checks)
        self.assertEqual(len(items), 51)  # A1 has no check template
        picked = manual.sample(items, 5, 4)
        self.assertEqual([p["key"] for p in picked][:2], ["C4/CONFIRMED/no_cbom", "S4/CONFIRMED/missing_edge"])
        self.assertEqual(len(picked), 4)
        self.assertEqual(picked, manual.sample(list(reversed(items)), 5, 4))

    def test_absolute_symlink_stays_inside_the_image(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "root"
            (root / "etc").mkdir(parents=True)
            (root / "etc" / "real").write_text("x")
            (root / "etc" / "link").symlink_to("/etc/real")
            (root / "etc" / "out").symlink_to("/../../etc/passwd")
            self.assertEqual(manual.inside(root, "/etc/link"), "etc/real")
            self.assertIsNone(manual.inside(root, "/etc/out"))


ROOT = Path(__file__).resolve().parent.parent


class TestCommittedResult(unittest.TestCase):
    """The held-out result file agrees with its lock, the frozen tag and the development corpus."""

    def setUp(self):
        self.h = json.loads((ROOT / "results" / "rq2_heldout.json").read_text(encoding="utf-8"))
        self.m = json.loads((ROOT / "results" / "manual_sample.json").read_text(encoding="utf-8"))
        self.lock = json.loads((ROOT / "corpus" / "heldout.lock.json").read_text(encoding="utf-8"))

    def test_rules_unchanged_since_the_tag_and_seed_is_new(self):
        self.assertEqual(self.h["frozen"]["tag"], config.load("heldout")["frozen_tag"])
        self.assertRegex(self.h["frozen"]["commit"], r"^[0-9a-f]{40}$")
        self.assertEqual(self.h["frozen"]["changed_since_tag"], [])
        self.assertNotEqual(self.h["seed"], config.load("bench")["seed"])

    def test_bases_were_never_used_in_development(self):
        dev = json.loads((ROOT / "results" / "rq2_bench.json").read_text(encoding="utf-8"))
        self.assertFalse(set(self.h["base_ids"]) & set(dev["base_ids"]))
        dev_lock = json.loads((ROOT / "corpus" / "openwrt.lock.json").read_text(encoding="utf-8"))
        used = {(t["subtarget"], t["profile"]) for t in dev_lock["targets"] + dev_lock["comparison"]}
        self.assertFalse({(t["subtarget"], t["profile"]) for t in self.lock["targets"]} & used)
        dev_tags = set(json.loads((ROOT / "corpus" / "havpe.json").read_text(encoding="utf-8"))["releases"])
        self.assertFalse({e["tag"] for e in self.lock["havpe"]} & dev_tags)
        self.assertEqual(len(self.h["base_ids"]), len(self.lock["targets"]) + len(self.lock["havpe"]))

    def test_errors_match_the_counts(self):
        self.assertEqual(len(self.h["errors"]["missed"]), self.h["micro"]["fn"])
        self.assertEqual(len(self.h["errors"]["false_positives"]), self.h["micro"]["fp"])
        self.assertEqual(self.h["cases"] - self.h["detected"], self.h["micro"]["fn"])

    def test_manual_sample_rows_record_command_and_agreement(self):
        self.assertEqual(self.m["size"], len(self.m["samples"]))
        self.assertEqual(self.m["agree"], sum(r["agree"] for r in self.m["samples"]))
        self.assertEqual(self.m["seed"], self.h["seed"])
        for r in self.m["samples"]:
            self.assertTrue(r["command"] or r.get("note"), r)
            self.assertIn(r["base"], self.h["base_ids"])


@unittest.skipUnless(TOOLS, "bash, jq, openssl, grep and sed are needed for the command checks")
class TestChecks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "root"
        db = self.root / "usr/lib/opkg/status"
        db.parent.mkdir(parents=True)
        db.write_text("Package: busybox\nVersion: 1.36.1-r2\nDepends: libc\nLicense: GPL-2.0-only\n\n"
                      "Package: kmod-extra\nVersion: 6.6-r1\nDepends: kernel\n\n", encoding="utf-8")
        cert = cf.cert("Old Root", cf.key("ec"), days=(-400, -10))
        (self.root / "etc/ssl").mkdir(parents=True)
        (self.root / "etc/ssl/ca.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (self.root / "usr/sbin").mkdir(parents=True)
        (self.root / "usr/sbin/dropbear").write_bytes(b"\x7fELF..ssh-rsa..")
        (self.root / "bin").mkdir()
        (self.root / "bin/busybox").write_bytes(make_elf(["libc.so"]))
        (self.root / "bin/sh").symlink_to("/bin/busybox")  # absolute link: skipped, never followed to the host
        info = self.root / "usr/lib/opkg/info"
        info.mkdir()
        (info / "busybox.list").write_text("/bin/sh\n/bin/busybox\n")
        (info / "busybox.control").write_text("Package: busybox\nLicense: GPL-2.0-only\n")
        (info / "libc.list").write_text("/lib/libc.so\n")
        self.bom = Path(self.tmp.name) / "bom.json"
        self.bom.write_text(json.dumps({"components": [
            {"name": "busybox", "version": "1.36.1", "licenses": [{"license": {"id": "GPL-2.0"}}]}]}))
        self.prof = Path(self.tmp.name) / "profiles.json"
        self.prof.write_text(json.dumps(_profiles(["dev"])))
        self.cfg = config.load("heldout")["manual"]
        self.not_after = cert.not_valid_after_utc.date().isoformat()

    def tearDown(self):
        self.tmp.cleanup()

    def run_check(self, key: str, item: dict) -> dict:
        return manual.check({"base": "b", "key": key, "item": item}, self.root,
                            {"bom": self.bom, "profiles": self.prof}, self.cfg, "dev", NOW)

    def test_true_findings_agree(self):
        cases = [("S1/CONFIRMED/undeclared", {"package": "kmod-extra"}),
                 ("S3a/CONFIRMED/version", {"component": "busybox", "declared": "1.36.1", "found": "1.36.1-r2"}),
                 ("S4/CONFIRMED/missing_edge", {"component": "busybox", "library": "libc.so", "provider": "libc"}),
                 ("S6/NEEDS-REVIEW/spelling", {"component": "busybox", "declared": "GPL-2.0", "found": "GPL-2.0-only"}),
                 ("S7/CONFIRMED/unbound", {"component": "busybox", "fields": "hashes, supplier, purl"}),
                 ("C1/NEEDS-REVIEW/protocol_ambiguous", {"file": "/usr/sbin/dropbear", "name": "ssh-rsa"}),
                 ("C3/CONFIRMED/expired", {"file": "/etc/ssl/ca.crt", "subject": "CN=Old Root",
                                           "not_after": self.not_after}),
                 ("C4/CONFIRMED/no_cbom", {"documents": 2})]
        for key, item in cases:
            with self.subTest(key):
                row = self.run_check(key, item)
                self.assertTrue(row["agree"], row)
                self.assertTrue(row["command"])

    def test_expired_certificate_found_in_a_long_bundle(self):
        """Regression: the agreement is judged on the whole output, not on its last 2,000 characters."""
        k = cf.key("ec")
        pem = b"".join(cf.cert(f"Filler {i:03d}", k).public_bytes(serialization.Encoding.PEM) for i in range(60))
        bundle = self.root / "etc/ssl/ca.crt"
        bundle.write_bytes(bundle.read_bytes() + pem)
        row = self.run_check("C3/CONFIRMED/expired", {"file": "/etc/ssl/ca.crt", "subject": "CN=Old Root",
                                                      "not_after": self.not_after})
        self.assertTrue(row["agree"])
        self.assertIn("Old Root", row["output"])
        self.assertLess(len(row["output"]), 300)

    def test_wrong_findings_disagree(self):
        cases = [("S1/CONFIRMED/undeclared", {"package": "busybox"}),
                 ("S3a/CONFIRMED/version", {"component": "busybox", "declared": "1.36.1", "found": "9.9-r1"}),
                 ("S4/CONFIRMED/missing_edge", {"component": "busybox", "library": "libz.so", "provider": "zlib"}),
                 ("S4/CONFIRMED/missing_edge", {"component": "busybox", "library": "libc.so", "provider": "zlib"}),
                 ("S6/NEEDS-REVIEW/spelling", {"component": "busybox", "declared": "GPL-2.0", "found": "MIT"}),
                 ("C1/NEEDS-REVIEW/protocol_ambiguous", {"file": "/usr/sbin/dropbear", "name": "ssh-dss"}),
                 ("C3/CONFIRMED/expired", {"file": "/etc/ssl/ca.crt", "subject": "CN=Old Root",
                                           "not_after": "2001-01-01"}),
                 ("C3/CONFIRMED/expired", {"file": "/etc/missing.crt", "subject": "CN=x", "not_after": "2001-01-01"})]
        for key, item in cases:
            with self.subTest(key):
                self.assertFalse(self.run_check(key, item)["agree"])


if __name__ == "__main__":
    unittest.main()
