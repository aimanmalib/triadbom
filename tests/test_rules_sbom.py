"""SBOM rules S1-S4, S6, S7: positive, negative and verdict label for each (Appendix A)."""

import tempfile
import unittest
from collections import Counter
from pathlib import Path

from tests.sbom_fixtures import component, default_bom, make_bom, make_profiles, make_rootfs
from triadbom import config
from triadbom.declared import claims
from triadbom.i18n import Messages
from triadbom.model import CONFIRMED, NEEDS_REVIEW, Finding
from triadbom.scan import analyse_rootfs

CFG = config.load("rules")


class SbomRuleTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def run_rules(self, db="apk", bom=None, profiles=True):
        self.calls = getattr(self, "calls", 0) + 1
        root = make_rootfs(self.tmp / f"root-{self.calls}", db)
        docs = [claims.load(bom or default_bom(self.tmp / "bom.json"))]
        if profiles:
            docs.append(claims.load(make_profiles(self.tmp / "profiles.json", "cd" * 32), "cd" * 32))
        return analyse_rootfs(root, docs, CFG)["findings"]

    @staticmethod
    def pick(findings, rule, verdict=None):
        return [f for f in findings if f.rule_id == rule and (verdict is None or f.verdict == verdict)]

    def test_s1_missing_components(self):
        found = self.run_rules()
        confirmed = {f.params["package"]: f.params["gap"] for f in self.pick(found, "S1", CONFIRMED)}
        self.assertEqual(confirmed, {"fw-blob": "granularity", "kmod-x": "granularity"})
        review = {f.message_key: f for f in self.pick(found, "S1", NEEDS_REVIEW)}
        self.assertEqual(review["finding.S1.abi_name"].params, {"package": "libfoo1", "declared": "libfoo"})
        self.assertEqual(review["finding.S1.unowned_elf"].params["file"], "/bin/stray")
        without_profile = self.run_rules(profiles=False)
        self.assertEqual({f.params["gap"] for f in self.pick(without_profile, "S1", CONFIRMED)}, {"accuracy"})

    def test_s1_negative_when_everything_is_declared(self):
        names = ["busybox", "libc", "libfoo1", "jansson4", "dnsmasq", "kmod-x", "fw-blob"]
        bom = make_bom(self.tmp / "full.json", [component(n) for n in names])
        self.assertEqual(self.pick(self.run_rules(bom=bom), "S1", CONFIRMED), [])

    def test_s2_phantom_and_profile_composition(self):
        found = self.pick(self.run_rules(), "S2")
        by_doc = {(f.params["document"], f.params["component"]): f for f in found}
        self.assertEqual(set(by_doc), {("bom.json", "ghost"), ("profiles.json", "absent-pkg")})
        self.assertEqual(by_doc[("bom.json", "ghost")].verdict, CONFIRMED)
        self.assertEqual(by_doc[("bom.json", "ghost")].params["gap"], "granularity")
        self.assertEqual(by_doc[("bom.json", "ghost")].claim.source_pointer, "/components/5")
        self.assertEqual(by_doc[("profiles.json", "absent-pkg")].evidence[0].value, False)

    def test_s2_without_package_database_needs_review(self):
        found = self.run_rules(db="none", profiles=False)
        self.assertEqual(Counter(f.verdict for f in self.pick(found, "S2")), {NEEDS_REVIEW: 6})
        self.assertEqual({f.params["component"] for f in self.pick(found, "S1", NEEDS_REVIEW)}, {"kernel"})

    def test_s3_versions(self):
        found = self.run_rules()
        s3a = {f.params["component"]: f.params["found"] for f in self.pick(found, "S3a", CONFIRMED)}
        self.assertEqual(s3a, {"busybox": "1.37.0-r6", "libc": "1.2.5-r4", "libfoo": "2.0-r1", "jansson": "2.14-r1",
                               "dnsmasq": "2.93-r1"})
        self.assertEqual(self.pick(found, "S3b"), [])
        bom = make_bom(self.tmp / "v.json", [component("dnsmasq", "2.90"), component("busybox", "1.37.0-r6")])
        found = self.run_rules(bom=bom)
        self.assertEqual([(f.verdict, f.message_key) for f in self.pick(found, "S3b")],
                         [(CONFIRMED, "finding.S3b.version"), (NEEDS_REVIEW, "finding.S3b.string_version")])
        self.assertEqual(self.pick(found, "S3a"), [])  # busybox declared exactly

    def test_s4_dependencies(self):
        found = self.pick(self.run_rules(), "S4", CONFIRMED)
        edges = sorted((f.params["component"], f.params["provider"]) for f in found)
        self.assertEqual(edges, [("busybox", "libc"), ("busybox", "libfoo"), ("dnsmasq", "libc"), ("jansson", "libc"),
                                 ("libfoo", "libc")])
        self.assertEqual({f.message_key for f in found}, {"finding.S4.missing_edge"})
        bom = make_bom(self.tmp / "d.json", [component("busybox", **{"bom-ref": "bb"}), component("libfoo", **{"bom-ref": "foo"})],
                       [{"ref": "bb", "dependsOn": ["foo"]}])
        found = self.pick(self.run_rules(bom=bom, profiles=False), "S4")
        self.assertEqual([(f.params["component"], f.params["provider"], f.message_key) for f in found],
                         [("busybox", "libc", "finding.S4.undeclared_provider"),
                          ("libfoo", "libc", "finding.S4.undeclared_provider")])

    def test_s6_licences(self):
        found = self.pick(self.run_rules(), "S6")
        got = {(f.verdict, f.message_key, f.params.get("component") or f.params.get("package")) for f in found}
        self.assertEqual(got, {(CONFIRMED, "finding.S6.different", "libfoo"), (NEEDS_REVIEW, "finding.S6.spelling", "dnsmasq"),
                               (CONFIRMED, "finding.S6.undeclared_firmware", "fw-blob")})
        bom = make_bom(self.tmp / "l.json", [component("busybox", licenses=None), component("libc", licenses=["MIT"])])
        found = self.pick(self.run_rules(bom=bom, profiles=False), "S6")
        self.assertIn((CONFIRMED, "finding.S6.missing", "busybox"),
                      {(f.verdict, f.message_key, f.params.get("component")) for f in found})

    def test_s7_provenance(self):
        found = self.pick(self.run_rules(), "S7", CONFIRMED)
        self.assertEqual(len(found), 5)
        self.assertNotIn("libc", {f.params["component"] for f in found})  # carries a purl

    def test_every_finding_has_evidence_and_a_message(self):
        found = self.run_rules() + self.run_rules(db="none", profiles=False)
        for lang in ("en", "ms"):
            msg = Messages(lang)
            for f in found:
                self.assertTrue(f.evidence)
                self.assertTrue(msg(f.message_key, **f.params))
                self.assertEqual(f.taxonomy, CFG["rules"][f.rule_id]["taxonomy"])

    def test_finding_requires_evidence_and_known_verdict(self):
        with self.assertRaises(ValueError):
            Finding("S1", "t", CONFIRMED, "k", [])
        with self.assertRaises(ValueError):
            Finding("S1", "t", "MAYBE", "k", [object()])


if __name__ == "__main__":
    unittest.main()
