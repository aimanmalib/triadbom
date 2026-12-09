"""Unified CycloneDX 1.6 BOM and the JSON / Markdown / SARIF / HTML reports (P7)."""

import copy
import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.crypto_fixtures import cert, key, key_pem, pem
from tests.fixtures import make_esp32
from tests.sbom_fixtures import default_bom, make_rootfs
from tests.test_cli import run
from triadbom import cli, config, report, schemas, unified
from triadbom.i18n import Messages
from triadbom.report_common import NotAScanResult, check_scan, message
from triadbom.scan import scan

SHA = "ab" * 32


def ev(path="/lib/apk/db/installed", offset=10, method="apk-db", subject="busybox"):
    return {"kind": "package", "subject": subject, "attribute": "present", "value": None, "artifact_path": path,
            "offset": offset, "sha256": SHA, "method": method}


def finding(rule, verdict, key="finding.S1.undeclared", params=None, claim=None, evidence=None):
    return {"rule_id": rule, "taxonomy": config.load("rules")["rules"].get(rule, {}).get("taxonomy", rule),
            "verdict": verdict, "message_key": key, "evidence": evidence or [ev()], "claim": claim,
            "impact_note": "", "params": params or {}}


def synthetic_scan(extra_s1: int = 0) -> dict:
    """A small scan result with every verdict, a claim, list-valued params and an evidence item without offset."""
    claim = {"bom": "sbom", "subject": "busybox", "attribute": "version", "value": "1.36",
             "source_file": "bom.json", "source_pointer": "/components/0/version"}
    findings = [
        finding("S1", "CONFIRMED", params={"package": "busybox", "version": "1.37 | <b>", "document": "bom.json",
                                            "gap": "accuracy"}),
        finding("S3a", "CONFIRMED", "finding.S3a.version", {"component": "busybox", "declared": "1.36", "found": "1.37"},
                claim),
        finding("S4", "NEEDS-REVIEW", "finding.S4.missing_edge", {"component": "busybox"},
                evidence=[ev("/bin/busybox", None, "elf-dynamic")]),  # 'provider' and 'library' missing on purpose
        finding("P1", "CONFIRMED", "finding.compliance.component_missing",
                {"standard": "ntia-2021", "element": "Supplier Name", "document": "bom.json", "missing": 1, "total": 1,
                 "coverage_pct": 0.0, "examples": ["a", "b"]}, evidence=[ev("bom.json", None, "cyclonedx")]),
        finding("U0", "UNVERIFIABLE", "finding.U0.unverifiable", {"reason": "encrypted"}, evidence=[ev("/", 0, "unpack")]),
        finding("A1", "NONE-FOUND", "finding.A1.none_found", {}, evidence=[ev("/", None, "tflite-scan")]),
    ]
    findings += [
        finding("C1", "NEEDS-REVIEW", "finding.C1.code_only", {"algorithm": "md5", "files": 1, "methods": "export-symbol",
                                                    "status": "deprecated", "note": "n", "source": "s"},
                evidence=[{**ev("/usr/lib/libmd.so", None, "export-symbol", "md5"), "kind": "crypto-symbol"}]),
        finding("C1", "NEEDS-REVIEW", "finding.C1.protocol_ambiguous", {"name": "ssh-rsa", "file": "/usr/sbin/dropbear",
                                                           "status": "deprecated", "note": "n", "source": "s"},
                evidence=[{**ev("/usr/sbin/dropbear", 21, "protocol-list", "ssh-rsa"), "kind": "protocol"}]),
        finding("C4", "NEEDS-REVIEW", "finding.C4.undeclared", {"algorithm": "aes", "methods": "constant", "document": "bom.json"},
                evidence=[{**ev("/usr/sbin/dropbear", 99, "constant", "aes"), "kind": "crypto-constant"}]),
    ]
    findings += [finding("S1", "CONFIRMED", params={"package": f"p{i}"}) for i in range(extra_s1)]
    return {
        "schema": "triadbom.scan/1", "tool": {"name": "triadbom", "version": "0.1.0"},
        "image": {"image": "dev-sysupgrade.bin", "sha256": SHA, "format": "squashfs", "verifiable": True, "reason": None},
        "documents": [{"kind": "cyclonedx", "file": "bom.json"}],
        "evidence": {
            "package_db": {"kind": "apk", "path": "/lib/apk/db/installed", "sha256": SHA, "packages": 1},
            "packages": [{"name": "busybox", "version": "1.37-r1", "origin": "busybox", "license": "GPL-2.0-only"}],
            "versions": [{"subject": "busybox", "value": "1.37", "artifact_path": "/bin/busybox", "offset": 5,
                          "method": "version-string"},
                         {"subject": "linux", "value": "6.12", "artifact_path": "/lib/modules/6.12", "offset": None,
                          "method": "path"}],
            "crypto": {"libraries": [ev("/usr/lib/libmbedcrypto.so", None, "elf-dynamic", "mbedtls")],
                       "algorithms": {"aes": ["constant"], "md5": ["export-symbol"], "rsa": ["protocol-list"],
                                      "sha256": ["constant"], "unknown-alg": ["export-symbol"]},
                       "algorithm_locations": {
                           # aes is placed apart from its C4 evidence (dropbear@99): the scan's own location must win
                           "aes": [{"method": "constant", "file": "/usr/lib/libmbedcrypto.so", "offset": 4096}],
                           "sha256": [{"method": "constant", "file": "/usr/lib/libx.so", "offset": 123}],  # no finding
                           "rsa": [{"method": "protocol-list", "file": "/usr/sbin/dropbear", "offset": 21}],
                           "unknown-alg": [{"method": "export-symbol", "file": "/usr/lib/libmbedcrypto.so",
                                            "offset": None}]},  # md5 left out: located through its C1 finding
                       "protocol": [{"name": "aes128-ctr", "file": "/usr/sbin/dropbear", "offset": 7},
                                    {"name": "ssh-rsa", "file": "/usr/sbin/dropbear", "offset": 21}],
                       "scanned_at": "2026-12-09T08:00:00+00:00",
                       "certificates": [{"path": "/etc/ssl/a.pem", "offset": 0, "file_sha256": SHA, "subject": "CN=a",
                                         "issuer": "CN=a", "serial": "1", "not_before": "2020-01-01T00:00:00+00:00",
                                         "not_after": "2030-01-01T00:00:00+00:00", "signature_hash": "sha1",
                                         "key_type": "RSA", "key_bits": 1024, "self_signed": True, "is_ca": False,
                                         "fingerprint": "cd" * 32}],
                       "private_keys": [{"path": "/etc/key.pem", "offset": 0, "file_sha256": SHA, "label": "RSA PRIVATE KEY",
                                         "key_type": "RSA", "key_bits": 1024, "reason": ""}]},
            "models": [{"format": "tflite", "offset": 64, "size": 100, "size_method": "exact", "sha256": "ef" * 32,
                        "schema_version": 3, "subgraphs": 1, "operators": ["CONV_2D"],
                        "inputs": [{"shape": [1, 3], "dtype": "INT8"}], "outputs": [{"shape": [1], "dtype": "UINT8"}],
                        "container": "/fw.bin", "declared_as": "okay_nabu"}],
        },
        "compliance": [{"file": "bom.json", "components": 1, "standards": {"ntia-2021": {
            "rule": "P1", "status": "final", "source_url": "https://example.org/ntia.pdf", "elements_met": 3,
            "elements_checked": 7, "coverage_pct": {}}}}],
        "summary": {"findings": len(findings)},
        "findings": findings,
    }


class UnifiedBomTests(unittest.TestCase):
    def test_synthetic_scan_is_valid_cyclonedx_16(self):
        bom = unified.build(synthetic_scan())
        self.assertEqual(schemas.cyclonedx_errors(bom), [])
        types = {c["bom-ref"]: c["type"] for c in bom["components"]}
        self.assertEqual(types["pkg:busybox"], "library")
        self.assertEqual(types["bin:linux"], "application")  # version string without an owning package
        self.assertEqual(types["model:" + "ef" * 32], "machine-learning-model")
        assets = {c["cryptoProperties"]["assetType"] for c in bom["components"] if c["type"] == "cryptographic-asset"}
        self.assertEqual(assets, {"algorithm", "protocol", "certificate", "related-crypto-material"})
        unknown = next(c for c in bom["components"] if c["name"] == "unknown-alg")
        self.assertEqual(unknown["cryptoProperties"]["algorithmProperties"]["primitive"], "other")

    def test_every_component_carries_a_located_occurrence(self):
        for comp in unified.build(synthetic_scan())["components"]:
            with self.subTest(ref=comp["bom-ref"]):
                occurrences = (comp.get("evidence") or {}).get("occurrences") or []
                self.assertTrue(occurrences)
                self.assertTrue(all(isinstance(o.get("location"), str) and o["location"].startswith("/")
                                    for o in occurrences))

    def test_algorithm_occurrences_come_from_the_scan_or_its_findings(self):
        refs = {c["bom-ref"]: c for c in unified.build(synthetic_scan())["components"]}
        self.assertEqual(refs["crypto:algorithm:aes"]["evidence"]["occurrences"],
                         [{"location": "/usr/lib/libmbedcrypto.so", "offset": 4096}])
        self.assertEqual(refs["crypto:algorithm:sha256"]["evidence"]["occurrences"],
                         [{"location": "/usr/lib/libx.so", "offset": 123}])
        self.assertEqual(refs["crypto:algorithm:md5"]["evidence"]["occurrences"], [{"location": "/usr/lib/libmd.so"}])
        self.assertEqual(refs["crypto:certificate:" + "cd" * 32]["evidence"]["occurrences"],
                         [{"location": "/etc/ssl/a.pem", "offset": 0}])

    def test_located_algorithms_never_fall_back_to_the_image_root(self):
        scanned = synthetic_scan()
        located = scanned["evidence"]["crypto"]["algorithm_locations"]
        for comp in unified.build(scanned)["components"]:
            name = comp["bom-ref"].removeprefix("crypto:algorithm:")
            if name in located:
                with self.subTest(alg=name):
                    self.assertNotIn("/", [o["location"] for o in comp["evidence"]["occurrences"]])

    def test_crypto_evidence_summary_keeps_capped_locations(self):
        from triadbom.evidence.crypto import CryptoEvidence
        from triadbom.model import Evidence
        found = CryptoEvidence(algorithms=[
            Evidence("crypto-constant", "sha256", "present", None, f"/usr/lib/lib{i}.so", 10 * i, None, "constant")
            for i in range(5)] + [Evidence("crypto-symbol", "md5", "present", None, "/bin/x", None, None, "export-symbol")])
        locs = found.summary(3)["algorithm_locations"]
        self.assertEqual(locs["sha256"], [{"method": "constant", "file": f"/usr/lib/lib{i}.so", "offset": 10 * i}
                                          for i in range(3)])
        self.assertEqual(locs["md5"], [{"method": "export-symbol", "file": "/bin/x", "offset": None}])
        self.assertEqual(found.summary(config.load("algorithms")["locations_per_algorithm"])["algorithm_locations"]
                         ["sha256"][4]["offset"], 40)

    def test_findings_are_attached_to_their_component(self):
        refs = {c["bom-ref"]: c for c in unified.build(synthetic_scan())["components"]}

        def attached(ref):
            return {p["value"] for p in refs[ref].get("properties", []) if p["name"] == "triadbom:finding"}
        self.assertIn("S3a:CONFIRMED", attached("pkg:busybox"))
        self.assertIn("C1:NEEDS-REVIEW", attached("crypto:algorithm:md5"))
        self.assertIn("C4:NEEDS-REVIEW", attached("crypto:algorithm:aes"))
        self.assertIn("C1:NEEDS-REVIEW", attached("crypto:algorithm:rsa"))  # via the SSH name ssh-rsa
        self.assertIn("C1:NEEDS-REVIEW", attached("crypto:protocol:ssh:/usr/sbin/dropbear"))
        self.assertNotIn("C1:NEEDS-REVIEW", attached("crypto:algorithm:aes"))

    def test_deterministic_serial_and_timestamp(self):
        a, b = unified.build(synthetic_scan()), unified.build(synthetic_scan())
        self.assertEqual(a["serialNumber"], b["serialNumber"])
        self.assertEqual(a["metadata"]["timestamp"], "2026-12-09T08:00:00+00:00")

    def test_validator_rejects_a_broken_bom(self):
        bom = unified.build(synthetic_scan())
        bad = copy.deepcopy(bom)
        bad["components"][0]["type"] = "gadget"
        self.assertTrue(schemas.cyclonedx_errors(bad))
        bad = copy.deepcopy(bom)
        bad["metadata"]["component"]["hashes"] = [{"alg": "SHA-256", "content": "xyz"}]
        self.assertTrue(schemas.cyclonedx_errors(bad))

    def test_compact_corpus_record_is_refused(self):
        with self.assertRaises(NotAScanResult):
            check_scan({"schema": "triadbom.scan/1", "findings": {"S1/CONFIRMED/undeclared": {}}})


class ReportTests(unittest.TestCase):
    def test_sarif_is_valid_210_and_maps_levels(self):
        log = report.sarif(synthetic_scan(), Messages("en"))
        self.assertEqual(schemas.sarif_errors(log), [])
        levels = {r["properties"]["verdict"]: r["level"] for r in log["runs"][0]["results"]}
        self.assertEqual(levels, config.load("report")["sarif_level"])
        s4 = next(r for r in log["runs"][0]["results"] if r["ruleId"] == "S4")
        self.assertNotIn("region", s4["locations"][0]["physicalLocation"])  # no offset -> no region
        bad = copy.deepcopy(log)
        bad["runs"][0]["results"][0]["level"] = "fatal"
        self.assertTrue(schemas.sarif_errors(bad))

    def test_missing_parameter_renders_as_question_mark(self):
        text = message(Messages("en"), finding("S4", "NEEDS-REVIEW", "finding.S4.missing_edge", {"component": "x"}))
        self.assertIn("?", text)
        self.assertNotIn("{", text)

    def test_canonical_json_has_messages_and_layers(self):
        data = report.canonical(synthetic_scan(), Messages("ms"))
        self.assertEqual(data["lang"], "ms")
        self.assertTrue(all(f["message"] and "{" not in f["message"] for f in data["findings"]))
        self.assertEqual(data["summary"]["layers"]["compliance"]["CONFIRMED"], 1)
        self.assertEqual(sum(data["summary"]["verdicts"].values()), len(data["findings"]))

    def test_markdown_escapes_pipes_and_truncates(self):
        limit = config.load("report")["rows_per_rule"]["md"]
        text = report.markdown(synthetic_scan(extra_s1=limit + 3), Messages("en"))
        self.assertIn("1.37 \\| <b>", text)
        self.assertIn(Messages("en")("report.more_rows", count=4), text)

    def test_html_is_self_contained_escaped_and_localised(self):
        limit = config.load("report")["rows_per_rule"]["html"]
        for lang in ("en", "ms"):
            with self.subTest(lang=lang):
                msg = Messages(lang)
                page = report.RENDERERS["html"](synthetic_scan(extra_s1=limit + 1), msg)
                self.assertIn(f'<html lang="{lang}">', page)
                self.assertNotRegex(page, r"<script|<link |src=\"http")
                self.assertNotIn("<b>,", page)  # parameter text is escaped
                self.assertIn("&lt;b&gt;", page)
                for verdict in config.load("report")["verdict_order"]:
                    self.assertIn(msg(f"verdict.{verdict}"), page)
                self.assertIn(msg("report.more_rows", count=2), page)

    def test_css_colours_come_from_tokens(self):
        css = Path(report.__file__).with_name("report.css").read_text(encoding="utf-8")
        rules = css[css.index("* {"):css.index("@media print")]  # everything after the token blocks
        self.assertEqual(re.findall(r"#[0-9a-fA-F]{3,8}\b", rules), [])
        self.assertNotIn("backdrop-filter", css)


class EndToEndTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def rootfs_scan(self) -> Path:
        root = make_rootfs(self.tmp / "src", "apk")
        (root / "etc" / "ssl").mkdir(parents=True, exist_ok=True)
        k = key("rsa", 1024)
        (root / "etc" / "ssl" / "dev.pem").write_bytes(pem(cert("dev.local", k)))
        (root / "etc" / "ssl" / "dev.key").write_bytes(key_pem(k))
        image = self.tmp / "dev-squashfs-sysupgrade.bin"
        subprocess.run(["mksquashfs", str(root), str(image), "-noappend", "-all-root", "-quiet", "-no-progress"],
                       check=True, capture_output=True)
        out = self.tmp / "scan.json"
        out.write_text(json.dumps(scan(image, [default_bom(self.tmp / "bom.json")]), default=str), encoding="utf-8")
        return out

    def test_cli_unify_and_every_report_format(self):
        src = self.rootfs_scan()
        bom_out = self.tmp / "unified.cdx.json"
        code, _, err = run("unify", str(src), "-o", str(bom_out))
        self.assertEqual(code, cli.EXIT_OK, err)
        bom = json.loads(bom_out.read_text(encoding="utf-8"))
        self.assertEqual(schemas.cyclonedx_errors(bom), [])
        kinds = {c["cryptoProperties"]["assetType"] for c in bom["components"] if c["type"] == "cryptographic-asset"}
        self.assertTrue({"certificate", "related-crypto-material"} <= kinds)
        for fmt in ("json", "md", "sarif", "html"):
            with self.subTest(fmt=fmt):
                out = self.tmp / f"report.{fmt}"
                code, _, err = run("--lang", "ms", "report", str(src), "--format", fmt, "-o", str(out))
                self.assertEqual(code, cli.EXIT_OK, err)
                text = out.read_text(encoding="utf-8")
                self.assertNotIn(str(self.tmp), text)
        self.assertEqual(schemas.sarif_errors(json.loads((self.tmp / "report.sarif").read_text())), [])

    def test_esp32_scan_unifies(self):
        image = self.tmp / "fw.ota.bin"
        md5 = next(c for c in config.load("algorithms")["constants"] if c["algorithm"] == "md5")
        sha = next(c for c in config.load("algorithms")["constants"] if c["name"] == "SHA-256 initial hash")
        table = b"".join(bytes.fromhex(w)[::-1] for w in md5["words"])  # little-endian, as an Xtensa build stores it
        sha_table = b"".join(bytes.fromhex(w)[::-1] for w in sha["words"])
        image.write_bytes(make_esp32(payload=b"\x00" * 40 + table + b"\x00" * 40 + sha_table + b"\x00" * 40))
        bom = unified.build(json.loads(json.dumps(scan(image, []), default=str)))
        self.assertEqual(schemas.cyclonedx_errors(bom), [])
        self.assertEqual(bom["metadata"]["component"]["type"], "firmware")
        alg = next(c for c in bom["components"] if c["bom-ref"] == "crypto:algorithm:md5")
        [occ] = alg["evidence"]["occurrences"]
        self.assertEqual(occ["location"], "/fw.ota.bin")
        self.assertIsInstance(occ.get("offset"), int)
        # every algorithm the scan located keeps exactly those offsets in the unified BOM, never the image root
        located = scan(image, [])["evidence"]["crypto"]["algorithm_locations"]
        self.assertEqual(set(located), {"md5", "sha256"})
        for name, locs in located.items():
            with self.subTest(alg=name):
                comp = next(c for c in bom["components"] if c["bom-ref"] == f"crypto:algorithm:{name}")
                self.assertEqual(comp["evidence"]["occurrences"],
                                 [{"location": "/fw.ota.bin", "offset": loc["offset"]} for loc in locs])
        sha_occ = next(c for c in bom["components"] if c["bom-ref"] == "crypto:algorithm:sha256")["evidence"]
        self.assertGreater(sha_occ["occurrences"][0]["offset"], occ["offset"])
        for comp in bom["components"]:
            with self.subTest(ref=comp["bom-ref"]):
                self.assertTrue(comp["evidence"]["occurrences"])

    def test_not_a_scan_result_exits_2(self):
        src = self.tmp / "x.json"
        src.write_text("[1, 2]", encoding="utf-8")
        for argv in (("unify", str(src)), ("report", str(src), "--format", "html")):
            with self.subTest(cmd=argv[0]):
                code, _, err = run(*argv)
                self.assertEqual(code, cli.EXIT_INPUT)
                self.assertIn(Messages("en")("report.not_scan", detail="").rstrip(": "), err)


if __name__ == "__main__":
    unittest.main()
