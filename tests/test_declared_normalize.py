"""Declared documents (CycloneDX, profiles.json) and name/version normalisation."""

import json
import tempfile
import unittest
from pathlib import Path

from tests.sbom_fixtures import component, default_bom, make_bom, make_profiles, make_rootfs
from triadbom import config, normalize
from triadbom.declared import claims
from triadbom.evidence import packages

NCFG = config.load("rules")["normalize"]


class DeclaredTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_cyclonedx_components_nested_and_licences(self):
        nested = component("parent", "1", ["MIT"], components=[component("child", "2")])
        expr = {"type": "library", "name": "expr", "version": "3", "licenses": [{"expression": "MIT OR Apache-2.0"}],
                "bom-ref": "r-expr", "hashes": [{"alg": "SHA-256", "content": "00"}]}
        crypto = {"type": "cryptographic-asset", "name": "AES"}
        path = make_bom(self.tmp / "b.json", [nested, expr, crypto], [{"ref": "r-expr", "dependsOn": ["r-x"]}])
        doc = claims.load(path)
        self.assertEqual([c.name for c in doc.components], ["parent", "child", "expr"])
        self.assertEqual(doc.components[1].pointer, "/components/0/components/0")
        self.assertEqual(doc.components[2].licenses, ["MIT OR Apache-2.0"])
        self.assertEqual(doc.dependencies, {"r-expr": ["r-x"]})
        claim = doc.components[0].claim("version", "1")
        self.assertEqual((claim.bom, claim.source_file, claim.source_pointer), ("sbom", "b.json", "/components/0/version"))
        self.assertEqual(doc.summary()["dependency_edges"], 1)

    def test_profiles_by_image_hash_then_prefix(self):
        path = make_profiles(self.tmp / "profiles.json", "ab" * 32)
        doc = claims.load(path, "ab" * 32)
        self.assertEqual(doc.details["profile"], "vendor_dev")
        self.assertEqual([c.name for c in doc.components], ["busybox", "libc", "dnsmasq", "kmod-x", "fw-blob", "absent-pkg"])
        self.assertEqual(claims.load(path, "00", "test-other-squashfs.bin").details["profile"], "other_dev")
        self.assertEqual(claims.load(path, "00", "unknown.bin").components, [])

    def test_unsupported_documents(self):
        (self.tmp / "x.json").write_text(json.dumps({"spdxVersion": "SPDX-2.3"}))
        (self.tmp / "y.json").write_text("not json")
        for name in ("x.json", "y.json"):
            with self.assertRaises(claims.UnsupportedDocument):
                claims.load(self.tmp / name)


class NormalizeTests(unittest.TestCase):
    def test_match_order_exact_origin_abi(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = packages.read(make_rootfs(Path(tmp) / "r", "apk"))
            doc = claims.load(default_bom(Path(tmp) / "b.json"))
        m = normalize.match(db, doc, NCFG)
        methods = {mt.package.name: (mt.component.name, mt.method) for mt in m.matches}
        self.assertEqual(methods["busybox"], ("busybox", normalize.EXACT))
        self.assertEqual(methods["jansson4"], ("jansson", normalize.ORIGIN))
        self.assertEqual(methods["libfoo1"], ("libfoo", normalize.ABI))  # origin foo-src is not declared
        self.assertEqual(sorted(p.name for p in m.unmatched_packages), ["fw-blob", "kmod-x"])
        self.assertEqual([c.name for c in m.unmatched_components], ["ghost"])

    def test_shared_origin_is_not_used(self):
        """Regression: two packages from one source (libubox) must not both claim the 'libubox' entry."""
        db = packages.PackageDb("apk", "/db", {
            "libblobmsg-json20260213": packages.Package("libblobmsg-json20260213", "1", "feeds/base/libs/libubox",
                                                        provides=["libblobmsg-json"]),
            "libubox20260213": packages.Package("libubox20260213", "1", "feeds/base/libs/libubox", provides=["libubox"])})
        doc = claims.cyclonedx.parse({"components": [component("libubox", "1"), component("libblobmsg-json", "1")]},
                                     "b.json", "")
        m = normalize.match(db, doc, NCFG)
        pairs = sorted((mt.package.name, mt.component.name) for mt in m.matches)
        self.assertEqual(pairs, [("libblobmsg-json20260213", "libblobmsg-json"), ("libubox20260213", "libubox")])
        self.assertEqual(m.unmatched_components, [])

    def test_versions(self):
        self.assertEqual(normalize.compare_versions("2.93", "2.93", NCFG), normalize.VERSION_EQUAL)
        self.assertEqual(normalize.compare_versions("2.93-r1", "2.93", NCFG), normalize.VERSION_RELEASE)
        kernel = "6.12.112~7f15b2e770f44b07009c08f8e8971baf-r1"
        self.assertEqual(normalize.compare_versions(kernel, "6.12.112", NCFG), normalize.VERSION_RELEASE)
        self.assertEqual(normalize.compare_versions("6.12.112.6.18.55-r2", "6.12.112", NCFG), normalize.VERSION_UPSTREAM)
        self.assertEqual(normalize.compare_versions("2.94-r1", "2.93", NCFG), normalize.VERSION_UPSTREAM)

    def test_licences(self):
        self.assertEqual(normalize.compare_licenses("GPL-2.0-or-later MPL-2.0", ["GPL-2.0-or-later", "MPL-2.0"], NCFG), "equal")
        self.assertEqual(normalize.compare_licenses("GPL-2.0-only", ["GPL-2.0"], NCFG), "spelling")
        self.assertEqual(normalize.compare_licenses("MIT", ["BSD-3-Clause"], NCFG), "different")
        self.assertEqual(normalize.compare_licenses("MIT OR Apache-2.0", ["Apache-2.0 OR MIT"], NCFG), "equal")


if __name__ == "__main__":
    unittest.main()
