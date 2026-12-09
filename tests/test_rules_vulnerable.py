"""Rule S5 and the NVD lookup: CPE conversion, cache, rate limit, NEEDS-REVIEW findings. No network."""

import io
import json
import tempfile
import unittest
import urllib.error
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from tests.sbom_fixtures import component, make_bom
from triadbom import config
from triadbom.declared import claims
from triadbom.fetch import PoliteClient
from triadbom.rules import vulnerable
from triadbom.vuln import NvdLookup, cpe23

CFG = config.load("rules")
FIXED = lambda: datetime(2026, 12, 9, tzinfo=timezone.utc)  # noqa: E731


class FakeNvd:
    """Answers robots.txt with 404 and CVE queries from a table keyed by virtualMatchString."""

    def __init__(self, table: dict[str, list[str]], fail: set[str] = frozenset()):
        self.table, self.fail, self.queries = table, fail, []

    def __call__(self, req, timeout=None):
        url = req.full_url
        if url.endswith("/robots.txt"):
            raise urllib.error.HTTPError(url, 404, "not found", {}, None)
        cpe = parse_qs(urlsplit(url).query)["virtualMatchString"][0]
        self.queries.append(cpe)
        if cpe in self.fail:
            raise urllib.error.HTTPError(url, 403, "forbidden", {}, None)
        ids = self.table.get(cpe, [])
        body = {"totalResults": len(ids), "vulnerabilities": [{"cve": {"id": i}} for i in ids]}
        return io.BytesIO(json.dumps(body).encode())


class Cpe23(unittest.TestCase):
    def test_converts_uri_and_escapes(self):
        self.assertEqual(cpe23("cpe:/a:busybox:busybox:1.37.0"), "cpe:2.3:a:busybox:busybox:1.37.0:*:*:*:*:*:*:*")
        self.assertEqual(cpe23("cpe:/a:w1.fi:hostapd:2025.08.26~ca266cc2"),
                         "cpe:2.3:a:w1.fi:hostapd:2025.08.26\\~ca266cc2:*:*:*:*:*:*:*")
        self.assertEqual(cpe23("cpe:/o:linux:linux_kernel"), "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*")

    def test_rejects_malformed(self):
        for bad in ("cpe:/a:x", "cpe:/z:a:b:1", "pkg:generic/x", "cpe:2.3:a:b"):
            self.assertIsNone(cpe23(bad), bad)


class S5Rule(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.cfg = {**CFG, "nvd": {**CFG["nvd"], "retries": 0, "ids_per_finding": 2}}
        self.bom = make_bom(self.tmp / "bom.json", [
            component("busybox", "1.37.0", cpe="cpe:/a:busybox:busybox:1.37.0"),
            component("kernel", "6.12.1", cpe="cpe:/o:linux:linux_kernel:6.12.1"),
            component("kmod-foo", "6.12.1", cpe="cpe:/o:linux:linux_kernel:6.12.1"),
            component("jansson", "2.14.1", cpe="cpe:/a:jansson_project:jansson:2.14.1"),
            component("libc", "1.2.5"),
        ])
        self.sleeps = []

    def tearDown(self):
        self._tmp.cleanup()

    def lookup(self, fake):
        client = PoliteClient(opener=fake, sleep=self.sleeps.append, clock=lambda: 0.0)
        return NvdLookup(self.cfg["nvd"], self.tmp / "cache", client, now=FIXED)

    def test_findings_are_needs_review_one_per_cpe(self):
        fake = FakeNvd({"cpe:2.3:a:busybox:busybox:1.37.0:*:*:*:*:*:*:*": ["CVE-2025-1", "CVE-2025-2", "CVE-2025-3"],
                        "cpe:2.3:o:linux:linux_kernel:6.12.1:*:*:*:*:*:*:*": ["CVE-2024-9"]})
        findings = vulnerable.check([claims.load(self.bom)], self.lookup(fake), self.cfg)
        self.assertEqual(len(fake.queries), 3)  # kernel and kmod-foo share one CPE; libc has none
        self.assertEqual([(f.rule_id, f.verdict) for f in findings], [("S5", "NEEDS-REVIEW")] * 2)
        busybox = next(f for f in findings if f.params["component"] == "busybox")
        self.assertEqual((busybox.params["cves"], busybox.params["ids"]), (3, ["CVE-2025-1", "CVE-2025-2"]))
        self.assertEqual(busybox.claim.source_pointer, "/components/0/cpe")
        kernel = next(f for f in findings if f.params["component"] == "kernel")
        self.assertEqual(kernel.params["components"], ["kernel", "kmod-foo"])
        self.assertEqual(kernel.evidence[0].kind, "advisory")
        self.assertTrue(all(s >= self.cfg["nvd"]["min_interval_s"] - 1e-9 for s in self.sleeps))

    def test_cache_serves_without_network(self):
        fake = FakeNvd({"cpe:2.3:a:busybox:busybox:1.37.0:*:*:*:*:*:*:*": ["CVE-2025-1"]})
        vulnerable.check([claims.load(self.bom)], self.lookup(fake), self.cfg)
        offline = NvdLookup(self.cfg["nvd"], self.tmp / "cache", None, now=FIXED)
        findings = vulnerable.check([claims.load(self.bom)], offline, self.cfg)
        self.assertEqual([f.params["component"] for f in findings], ["busybox"])
        self.assertEqual(findings[0].params["fetched_at"], "2026-12-09T00:00:00Z")
        empty = NvdLookup(self.cfg["nvd"], self.tmp / "other", None)
        self.assertEqual(vulnerable.check([claims.load(self.bom)], empty, self.cfg), [])

    def test_refused_lookup_is_unverifiable(self):
        fake = FakeNvd({}, fail={"cpe:2.3:a:jansson_project:jansson:2.14.1:*:*:*:*:*:*:*"})
        findings = vulnerable.check([claims.load(self.bom)], self.lookup(fake), self.cfg)
        self.assertEqual([(f.verdict, f.params["cpe"].split(":")[4]) for f in findings], [("UNVERIFIABLE", "jansson")])

    def test_openwrt_experiment_aggregates(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "s5_openwrt", Path(__file__).resolve().parent.parent / "experiments" / "s5_openwrt.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        fake = FakeNvd({"cpe:2.3:o:linux:linux_kernel:6.12.1:*:*:*:*:*:*:*": ["CVE-2024-9", "CVE-2024-10"]})
        result = mod.evaluate([("r", "a/b", self.bom)], self.lookup(fake))
        self.assertEqual((result["components"], result["components_with_cpe"]), (5, 4))
        self.assertEqual((result["distinct_cpes"], result["distinct_cpes_with_cves"]), (3, 1))
        self.assertEqual(result["findings_by_verdict"], {"NEEDS-REVIEW": 1})
        self.assertEqual(result["lookup_dates"], ["2026-12-09", "2026-12-09"])


if __name__ == "__main__":
    unittest.main()
