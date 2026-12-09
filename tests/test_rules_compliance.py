"""Compliance rules P1-P3: NTIA 2021, CISA 2025 and BSI TR-03183-2 minimum elements (data/policy.json)."""

import copy
import json
import tempfile
import unittest
from pathlib import Path

from triadbom import config
from triadbom.declared import claims
from triadbom.rules import compliance

POLICY = config.load("policy")["minimum_elements"]
CFG = config.load("rules")


def full_component(name: str, ref: str) -> dict:
    """A component carrying every element of all three lists."""
    return {
        "type": "library", "name": name, "version": "1.0.0", "bom-ref": ref,
        "supplier": {"name": "Example Project"},
        "manufacturer": {"name": "Example Project", "url": ["https://example.org"]},
        "purl": f"pkg:generic/{name}@1.0.0",
        "hashes": [{"alg": "SHA-256", "content": "ab" * 32}],
        "licenses": [{"license": {"id": "MIT", "acknowledgement": "concluded"}}],
        "externalReferences": [{"type": "distribution", "url": "https://example.org/x.tar.gz",
                                "hashes": [{"alg": "SHA-512", "content": "cd" * 64}]}],
        "properties": [{"name": "bsi:component:filename", "value": f"{name}.so"},
                       {"name": "bsi:component:executable", "value": "executable"},
                       {"name": "bsi:component:archive", "value": "no archive"},
                       {"name": "bsi:component:structured", "value": "structured"}],
    }


def full_doc() -> dict:
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {
            "timestamp": "2026-12-01T00:00:00Z",
            "authors": [{"name": "Example Builder"}],
            "manufacturer": {"name": "Example Builder", "url": ["https://example.org"]},
            "tools": {"components": [{"type": "application", "name": "example-sbom-tool"}]},
            "lifecycles": [{"phase": "build"}],
        },
        "components": [full_component("liba", "a"), full_component("libb", "b"),
                       {"type": "cryptographic-asset", "name": "AES-128-GCM"}],
        "dependencies": [{"ref": "a", "dependsOn": ["b"]}, {"ref": "b", "dependsOn": []}],
        "compositions": [{"aggregate": "complete", "dependencies": ["a", "b"]}],
    }


class CompliancePolicy(unittest.TestCase):
    def test_each_standard_cites_its_source(self):
        rules = [s["rule"] for s in POLICY["standards"]]
        self.assertEqual(rules, ["P1", "P2", "P3"])
        for std in POLICY["standards"]:
            with self.subTest(std=std["id"]):
                self.assertTrue(std["source_url"].startswith("https://"))
                self.assertTrue(std["elements"])
                self.assertIn(std["rule"], CFG["rules"])
                for el in std["elements"]:
                    self.assertIn(el["scope"], ("document", "component"))
                    self.assertTrue(el.get("any_of") or el.get("check"), el["id"])
                    for path in el.get("any_of", []):
                        compliance._segments(path)  # every path parses

    def test_ntia_lists_the_seven_data_fields(self):
        ntia = next(s for s in POLICY["standards"] if s["rule"] == "P1")
        self.assertEqual(len(ntia["elements"]), 7)


class PathValues(unittest.TestCase):
    def test_walks_arrays_and_filters(self):
        node = {"a": [{"b": {"c": 1}}, {"b": [{"c": 2}, {"c": ""}]}],
                "p": [{"name": "x", "value": "1"}, {"name": "y", "value": "2"}]}
        self.assertEqual(compliance.values(node, "a.b.c"), [1, 2])
        self.assertEqual(compliance.values(node, "p[name=y].value"), ["2"])
        self.assertEqual(compliance.values(node, "p[name=z].value"), [])
        self.assertEqual(compliance.values(node, "missing.x"), [])


class ComplianceRules(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def run_doc(self, doc: dict):
        path = self.tmp / "sbom.cdx.json"
        path.write_text(json.dumps(doc))
        return compliance.check([claims.load(path)], POLICY, CFG)

    def test_complete_document_has_no_findings(self):
        findings, summary = self.run_doc(full_doc())
        self.assertEqual(findings, [], [(f.rule_id, f.params) for f in findings])
        self.assertEqual(summary[0]["components"], 2)  # the crypto asset is not a software component
        for std in summary[0]["standards"].values():
            self.assertEqual(std["elements_met"], std["elements_checked"])

    def test_openwrt_shaped_document(self):
        """CycloneDX 1.4, timestamp only, no supplier, hashes or dependencies, CPE on some components."""
        doc = {"bomFormat": "CycloneDX", "specVersion": "1.4", "version": 1,
               "metadata": {"timestamp": "2025-10-21T12:59:33Z"},
               "components": [{"type": "application", "name": "busybox", "version": "1.37.0-r1",
                               "licenses": [{"license": {"name": "GPL-2.0"}}], "cpe": "cpe:2.3:a:busybox:busybox:1.37.0"},
                              {"type": "library", "name": "libc", "version": "1.2.5-r4"}]}
        findings, summary = self.run_doc(doc)
        got = {(f.rule_id, f.params["element"]) for f in findings}
        self.assertIn(("P1", "Supplier Name"), got)
        self.assertIn(("P1", "Author of SBOM Data"), got)
        self.assertIn(("P1", "Dependency Relationship"), got)
        self.assertNotIn(("P1", "Timestamp"), got)
        self.assertNotIn(("P1", "Component Name"), got)
        self.assertIn(("P2", "Tool Name"), got)
        self.assertIn(("P2", "Generation Context"), got)
        self.assertIn(("P3", "SBOM format (CycloneDX 1.6 or higher)"), got)
        ids = next(f for f in findings if f.rule_id == "P1" and f.params["element"] == "Other Unique Identifiers")
        self.assertEqual((ids.params["missing"], ids.params["total"], ids.params["coverage_pct"]), (1, 2, 50.0))
        self.assertEqual(ids.params["examples"], ["libc"])
        self.assertEqual(summary[0]["standards"]["ntia-2021"]["coverage_pct"]["other_unique_identifiers"], 50.0)
        lic = next(f for f in findings if f.rule_id == "P2" and f.params["element"] == "License")
        self.assertEqual(lic.params["missing"], 1)
        version = next(f for f in findings if f.message_key == "finding.compliance.spec_version")
        self.assertEqual((version.params["found"], version.params["required"]), ("1.4", "1.6"))
        self.assertTrue(all(f.verdict == "CONFIRMED" and f.evidence for f in findings))

    def test_dependency_relationship_counts_graph_and_nesting(self):
        doc = full_doc()
        doc["dependencies"] = [{"ref": "a", "dependsOn": []}]
        doc["components"][0]["components"] = [dict(full_component("inner", "i"))]
        findings, _ = self.run_doc(doc)
        dep = [f for f in findings if f.params["element"] == "Dependency Relationship"]
        self.assertEqual({f.rule_id for f in dep}, {"P1", "P2"})
        self.assertEqual([f.params["examples"] for f in dep], [["libb"], ["libb"]])  # inner is nested: included

    def test_bsi_needs_its_own_fields(self):
        doc = full_doc()
        for comp in doc["components"][:2]:
            comp["externalReferences"][0]["hashes"] = [{"alg": "SHA-256", "content": "ef" * 32}]
            comp["licenses"][0]["license"].pop("acknowledgement")
        del doc["compositions"]
        del doc["metadata"]["manufacturer"]
        findings, _ = self.run_doc(doc)
        got = {(f.rule_id, f.params["element"]) for f in findings}
        self.assertEqual({r for r, _ in got}, {"P3"})  # NTIA and CISA accept the remaining fields
        self.assertEqual({e for _, e in got}, {
            "Hash value of the deployable component (SHA-512)", "Distribution licences",
            "Dependencies on other components (completeness indicated)", "Creator of the SBOM"})

    def test_licence_expression_with_acknowledgement(self):
        doc = full_doc()
        for comp in doc["components"][:2]:
            comp["licenses"] = [{"expression": "MIT OR Apache-2.0", "acknowledgement": "concluded"}]
        findings, _ = self.run_doc(doc)
        self.assertEqual(findings, [])

    def test_profiles_documents_are_not_checked(self):
        path = self.tmp / "profiles.json"
        path.write_text(json.dumps({"target": "x/y", "profiles": {}}))
        self.assertEqual(compliance.check([claims.load(path)], POLICY, CFG), ([], []))

    def test_policy_values_drive_the_rule(self):
        policy = copy.deepcopy(POLICY)
        ntia = policy["standards"][0]
        ntia["elements"] = [e for e in ntia["elements"] if e["id"] == "timestamp"]
        doc = full_doc()
        del doc["metadata"]["timestamp"]
        path = self.tmp / "sbom.cdx.json"
        path.write_text(json.dumps(doc))
        findings, _ = compliance.check([claims.load(path)], {**policy, "standards": [ntia]}, CFG)
        self.assertEqual([(f.rule_id, f.message_key) for f in findings], [("P1", "finding.compliance.document_missing")])


if __name__ == "__main__":
    unittest.main()


class OpenWrtExperiment(unittest.TestCase):
    def test_evaluate_aggregates_per_document(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "compliance_openwrt", Path(__file__).resolve().parent.parent / "experiments" / "compliance_openwrt.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        plan = {"targets": [{"release": "r", "subtarget": "a/b", "bom_url": "u1"},
                            {"release": "r", "subtarget": "a/b", "bom_url": "u1"}],
                "comparison": [{"release": "q", "subtarget": "a/b", "bom_url": "u2"}]}
        self.assertEqual(mod.documents(plan), [("r", "a/b", "u1"), ("q", "a/b", "u2")])
        with tempfile.TemporaryDirectory() as tmp:
            good, bad = Path(tmp) / "good.json", Path(tmp) / "bad.json"
            good.write_text(json.dumps(full_doc()))
            doc = full_doc()
            del doc["metadata"]["timestamp"]
            bad.write_text(json.dumps(doc))
            result = mod.evaluate([("r", "a/b", good), ("q", "a/b", bad)])
        self.assertEqual(result["documents"], 2)
        ntia = result["standards"]["ntia-2021"]
        self.assertEqual((ntia["documents_fully_compliant"], ntia["elements_met_min"]), (1, 6))
        self.assertEqual(ntia["elements_never_met"], [])
