"""P10 experiments: second-tool validation, RQ1/RQ4 aggregation, the frozen digest and figure data (no network)."""

import hashlib
import importlib.util
import json
import shutil
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from triadbom import config, corpus_scan as cs, corpus_validate as cv, rq1, rq4
from triadbom.bench import synth
from triadbom.declared.cyclonedx import DeclaredComponent, DeclaredDoc

ROOT = Path(__file__).resolve().parent.parent
CFG = config.load("baselines")


def load_script(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "experiments" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def group(fields, rows):
    return {"fields": fields, "rows": rows}


def record(release="r1", sub="t/a", profile="p", by_rule=None, rows=None, timing=None, memory=None, crypto=None):
    by_rule = by_rule or {"S1": {"CONFIRMED": 2}}
    return {"schema": cs.SCHEMA,
            "target": {"release": release, "subtarget": sub, "profile": profile},
            "image": {"verifiable": True}, "evidence": {"package_db": {"kind": "apk", "packages": 3},
                                                       "crypto": crypto or {"certificates": 2}},
            "summary": {"findings": sum(sum(v.values()) for v in by_rule.values()), "by_rule": by_rule},
            "findings": {}, "validation": {"rows": rows or []},
            "timing_s": timing or {"download": 1.0, "unpack": 0.5, "extract": 2.0, "evaluate": 0.1,
                                   "analyse": 2.1, "reevaluate": 0.05, "total": 3.6},
            "memory_mib": memory or {"scanner": 70.0, "children": 200.0}}


class ValidateTests(unittest.TestCase):
    PACKAGES = {"busybox": ["1.37.0-r1", []], "libjson-c5": ["0.18-r1", []], "jansson": ["2.14-r3", []]}

    def fake_syft(self, root, cfg):
        return {"packages": self.PACKAGES}

    def test_sbom_rows_agree_and_disagree(self):
        findings = {
            "S1/CONFIRMED/undeclared": group(["package"], [["busybox"], ["ghost"]]),
            "S3a/CONFIRMED/version": group(["component", "declared", "found"],
                                           [["libjson-c", "0.18", "0.18-r1"], ["jansson", "2.14", "2.14-r9"]]),
            "S1/NEEDS-REVIEW/abi_name": group(["package"], [["x"]]),  # not a checked group
        }
        out = cv.validate(findings, Path("/nonexistent"), CFG, syft=self.fake_syft)
        self.assertEqual(out["rows"], [["S1", "busybox", True], ["S1", "ghost", False],
                                       ["S3a", "libjson-c", True], ["S3a", "jansson", False]])

    def test_abi_suffix_needs_a_digit(self):
        self.assertTrue(cv._version_match({"libfoo2": ["1-r1", []]}, "libfoo", "1-r1"))
        self.assertFalse(cv._version_match({"libfoobar": ["1-r1", []]}, "libfoo", "1-r1"))

    def test_syft_failure_is_reported_not_raised(self):
        def broken(root, cfg):
            raise RuntimeError("boom")
        out = cv.validate({"S1/CONFIRMED/undeclared": group(["package"], [["a"]])}, Path("/x"), CFG, syft=broken)
        self.assertEqual(out["rows"], [])
        self.assertIn("syft: RuntimeError: boom", out["error"])

    def test_nothing_to_check_skips_the_tools(self):
        def never(root, cfg):
            raise AssertionError("syft must not run")
        self.assertEqual(cv.validate({"S4/CONFIRMED/missing_edge": group(["c"], [["a"]])}, Path("/x"), CFG,
                                     syft=never), {"rows": []})

    @unittest.skipUnless(shutil.which("openssl"), "openssl CLI not installed")
    def test_crypto_rows_use_openssl_on_the_same_file(self):
        now = datetime.now(timezone.utc)
        ca, strong = synth.new_key("rsa", 2048), synth.new_key("rsa", 2048)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc").mkdir()
            (root / "etc" / "old.pem").write_bytes(synth.pem(synth.cert("old", strong, now, "ca", ca, (-730, -365))))
            (root / "etc" / "ok.pem").write_bytes(synth.pem(synth.cert("ok", strong, now, "ca", ca)))
            findings = {"C3/CONFIRMED/expired": group(["file", "subject"], [["/etc/old.pem", "CN=old"],
                                                                             ["/etc/ok.pem", "CN=ok"],
                                                                             ["/etc/missing.pem", "CN=x"]])}
            out = cv.validate(findings, root, CFG, syft=None)
        self.assertEqual(out["rows"], [["C3", "/etc/old.pem", True], ["C3", "/etc/ok.pem", False],
                                       ["C3", "/etc/missing.pem", False]])

    def test_sample_is_deterministic_stratified_and_bounded(self):
        recs = [record(profile=f"p{i}", rows=[["S1", f"a{i}", True], ["S3a", f"b{i}", i % 2 == 0], ["C3", f"/c{i}", True]])
                for i in range(10)]
        s1, s2 = cv.sample(recs, 7), cv.sample(list(reversed(recs)), 7)
        self.assertEqual(s1, s2)
        self.assertEqual(len(s1), 7)
        self.assertEqual([x["rule"] for x in s1[:3]], ["C3", "S1", "S3a"])  # round-robin over rules
        self.assertEqual(len(cv.sample(recs[:1], 40)), 3)
        self.assertEqual(cv.agreement(recs)["S3a"], {"checked": 10, "agree": 5})


class AggregateTests(unittest.TestCase):
    def test_one_bom_change_removes_exactly_one_component(self):
        comp = [DeclaredComponent(n, "1", f"/components/{i}", "y") for i, n in enumerate(("a", "b"))]
        docs = [DeclaredDoc("cyclonedx", "x", "0", []), DeclaredDoc("profiles", "y", "0", comp)]
        out = cs.one_bom_change(docs)
        self.assertEqual([len(d.components) for d in out], [0, 1])
        self.assertEqual(len(docs[1].components), 2)  # originals untouched

    def test_rq1_build_counts_layers_comparison_and_validation(self):
        recs = [record("25", "ath79/generic", "a", {"S1": {"CONFIRMED": 2}, "C3": {"CONFIRMED": 1}},
                       rows=[["S1", "x", True], ["C3", "/f", False]]),
                record("25", "x86/64", "b", {"S7": {"CONFIRMED": 4}, "A1": {"NONE-FOUND": 1}}),
                record("24", "ath79/generic", "a", {"S1": {"CONFIRMED": 5}})]
        havpe = {"releases": [{"release": "26.6.0", "summary": {"by_rule": {"A2": {"CONFIRMED": 5}, "X2": {"CONFIRMED": 1}}},
                               "elapsed_s": 0.7, "embedded_models": 5}]}
        res = rq1.build(recs, havpe, {"release": "25", "comparison": {"old": "24", "subtarget": "ath79/generic"}}, 40)
        ow = res["openwrt"]
        self.assertEqual((ow["images"], ow["subtargets"]), (2, 2))
        self.assertEqual((res["images"], res["subtargets"], res["releases"]), (3, 2, ["24", "25"]))
        self.assertEqual(ow["by_bom_confirmed"], {"cbom": 1, "sbom": 6, "aibom": 0})
        self.assertEqual(ow["images_with_confirmed"], {"A1": 0, "C3": 1, "S1": 1, "S7": 1})
        cmp_ = res["release_comparison"]
        self.assertEqual(cmp_["devices"], 1)
        self.assertEqual(cmp_["releases"]["24"]["findings_by_rule"], {"S1": {"CONFIRMED": 5}})
        self.assertEqual(res["voice_pe"]["by_bom"], {"aibom": 5, "cross": 1})
        self.assertEqual(res["validation"]["agreement"], {"C3": {"agree": 0, "checked": 1},
                                                          "S1": {"agree": 1, "checked": 1}})
        self.assertEqual(len(res["validation"]["sample"]), 2)

    def test_rq4_distributions_and_rerun(self):
        recs = [record(profile=str(i), timing={"download": 1.0, "unpack": 1.0, "extract": 1.0, "evaluate": 1.0,
                                               "analyse": float(i), "reevaluate": 0.5, "total": float(i + 2)},
                       memory={"scanner": 60.0 + i, "children": 100.0}) for i in range(1, 6)]
        res = rq4.build(recs, {"releases": [{"release": "26.6.0", "elapsed_s": 0.7}]})
        self.assertEqual(res["images"], 5)
        self.assertEqual(res["seconds_per_image"]["total"]["median"], 5.0)
        self.assertEqual(res["seconds_per_image_without_download"]["median"], 4.0)
        self.assertEqual(res["corpus_total_s"], 25.0)
        self.assertEqual(res["peak_memory_mib"]["scanner"]["max"], 65.0)
        self.assertEqual(res["rerun_after_one_bom_change"]["full_analysis_over_rerun_median"], 6.0)
        self.assertEqual(res["voice_pe_seconds"], {"26.6.0": 0.7})


class FrozenAndFigureTests(unittest.TestCase):
    def test_digest_lists_every_result_json(self):
        freeze = load_script("freeze")
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "a.json").write_text("{}")
            (Path(tmp) / "note.txt").write_text("x")
            self.assertEqual(freeze.digest_files(Path(tmp)), {"a.json": hashlib.sha256(b"{}").hexdigest()})

    def test_quick_run_records_are_not_frozen(self):
        freeze = load_script("freeze")
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("harness.json", "triad_example.json", "rq1.json"):
                (Path(tmp) / name).write_text("{}")
            self.assertEqual(list(freeze.digest_files(Path(tmp))), ["rq1.json"])
        listed = json.loads((ROOT / "results" / "FROZEN").read_text())["files"]
        self.assertFalse(set(listed) & set(freeze.RERECORDED))

    def test_frozen_results_match_when_present(self):
        frozen = ROOT / "results" / "FROZEN"
        if not frozen.exists():
            self.skipTest("results not frozen yet")
        data = json.loads(frozen.read_text())
        for name, digest in data["files"].items():
            self.assertEqual(hashlib.sha256((ROOT / "results" / name).read_bytes()).hexdigest(), digest, name)

    def test_figure_data(self):
        fig = load_script("figures")
        rows = fig.rq1_rows({"openwrt": {"images": 4, "images_with_confirmed": {"S7": 4, "C3": 1, "A1": 0}}})
        self.assertEqual(rows, [("S7", 1.0), ("C3", 0.25)])
        rq3 = {"classes": ["S1", "C2"], "triadbom": {"per_class": {"S1": {"recall": 1.0}, "C2": {"recall": 1.0}}},
               "baselines": {"syft_diff": {"mode": "label", "per_class": {"S1": {"recall": 1.0}, "C2": {"recall": 0.0}}},
                             "sbomqs": {"mode": "flag", "per_class": {"S1": {"recall": 0.5}}}}}
        names, classes, matrix = fig.rq3_matrix(rq3)
        self.assertEqual((names, classes), (["TriadBOM", "syft_diff", "sbomqs*"], ["S1", "C2"]))
        self.assertEqual(matrix, [[1.0, 1.0], [1.0, 0.0], [0.5, 0.0]])


if __name__ == "__main__":
    unittest.main()
