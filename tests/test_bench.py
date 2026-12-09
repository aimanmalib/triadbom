"""Mutation benchmark (paper Sec. 5, RQ2): clean BOM, operators, scoring, the declared key-size check (C4), offline."""

import copy
import json
import tempfile
import unittest
from pathlib import Path

from tests import crypto_fixtures as cf
from tests.model_fixtures import build_tflite
from tests.sbom_fixtures import make_rootfs
from triadbom import config
from triadbom.bench import mutate, runner, score, truth
from triadbom.declared import cyclonedx
from triadbom.model import CONFIRMED, NEEDS_REVIEW, Evidence, Finding
from triadbom.scan import evaluate_rootfs, extract_rootfs

CFG, CATALOGUE, BENCH = config.load("rules"), config.load("algorithms"), config.load("bench")
EV = [Evidence("image", "x", "a", None, "/", None, None, "test")]


def small_bench(samples: int = 2) -> dict:
    bench = copy.deepcopy(BENCH)
    bench["samples"] = samples
    return bench


def add_bundle(root: Path) -> None:
    """Two certificates with different key sizes in one bundle file, as a CA bundle has."""
    ca = cf.key("rsa", 2048)
    bundle = cf.pem(cf.cert("bench-root-a", ca, ca=True)) + cf.pem(cf.cert("bench-root-b", cf.key("ec"), ca=True))
    (root / "etc/ssl/certs").mkdir(parents=True, exist_ok=True)
    (root / "etc/ssl/certs/ca-certificates.crt").write_bytes(bundle)


class BenchRootfsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.root = make_rootfs(Path(cls._tmp.name) / "root")
        add_bundle(cls.root)
        cls.ev = extract_rootfs(cls.root, CFG)
        cls.clean = truth.openwrt_bom(cls.ev, CFG, CATALOGUE, "synthetic")

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def findings(self, doc):
        return evaluate_rootfs(self.ev, [cyclonedx.parse(doc, "b.json", "")], CFG, now=cf.NOW)["findings"]

    def test_clean_bom_declares_the_evidence(self):
        names = {c["name"] for c in self.clean["components"] if c["type"] == "library"}
        self.assertEqual(names, set(self.ev.db.packages))
        edges = {(d["ref"], x) for d in self.clean["dependencies"] for x in d["dependsOn"]}
        self.assertIn(("pkg:busybox", "pkg:libfoo1"), edges)
        sizes = sorted(c["cryptoProperties"]["relatedCryptoMaterialProperties"]["size"] for c in self.clean["components"]
                       if c["type"] == "cryptographic-asset" and "relatedCryptoMaterialProperties" in c["cryptoProperties"])
        self.assertEqual(sizes, [256, 2048])
        algs = {c["bom-ref"] for c in self.clean["components"] if c.get("cryptoProperties", {}).get("assetType") == "algorithm"}
        self.assertEqual(algs, {"crypto:rsa", "crypto:ecdsa"})

    def test_clean_bom_leaves_no_confirmed_consistency_finding(self):
        consistency = set(BENCH["consistency_rules"])
        confirmed = [(f.rule_id, f.message_key) for f in self.findings(self.clean)
                     if f.rule_id in consistency and f.verdict == CONFIRMED]
        self.assertEqual(confirmed, [])

    def test_every_operator_is_detected_on_the_synthetic_base(self):
        rec = runner.run_rootfs("synthetic", self.root, small_bench(), mutate.Keys(BENCH), cf.NOW)
        ops = {c["op"] for c in rec["cases"]}
        expected = {op for op, s in BENCH["operators"].items() if "openwrt" in s["applies"]}
        self.assertEqual(ops, expected)
        missed = [(c["op"], c["label"]) for c in rec["cases"] if not c["detected"]]
        self.assertEqual(missed, [])
        self.assertEqual([c for c in rec["cases"] if c["fp"]], [])
        self.assertTrue((self.root / "etc/ssl/certs/ca-certificates.crt").exists())
        self.assertFalse(any(self.root.rglob("triadbench-*")), "the base root filesystem must stay unmodified")
        self.assertFalse((self.root.parent / "root.case").exists())

    def test_injected_file_does_not_write_through_a_hard_link(self):
        bench = small_bench(1)
        bench["inject"]["E1"] = "/etc/ssl/certs/ca-certificates.crt"  # replace a file the base already has
        rec = runner.run_rootfs("synthetic", self.root, bench, mutate.Keys(BENCH), cf.NOW)
        self.assertTrue(all(c["detected"] for c in rec["cases"] if c["op"].startswith("E")))
        bundle = (self.root / "etc/ssl/certs/ca-certificates.crt").read_bytes()
        self.assertEqual(bundle.count(b"BEGIN CERTIFICATE"), 2)

    def test_declared_cases_are_seeded(self):
        args = (["M1", "M3", "M5", "M6"], small_bench(3), CFG, CATALOGUE, set())
        first = [c.label for c in mutate.declared_cases("b", self.clean, *args)]
        again = [c.label for c in mutate.declared_cases("b", self.clean, *args)]
        self.assertEqual(first, again)
        other = copy.deepcopy(args[1])
        other["seed"] += 1
        moved = [c.label for c in mutate.declared_cases("b", self.clean, args[0], other, *args[2:])]
        self.assertEqual(len(moved), len(first))
        self.assertNotEqual(moved, first, "the seed chooses the subjects")

    def test_each_mutation_changes_only_its_subject(self):
        cases = mutate.declared_cases("b", self.clean, ["M3", "M4", "M6", "M7"], small_bench(1), CFG, CATALOGUE, set())
        for case in cases:
            changed = [(a["name"], b["name"]) for a, b in zip(self.clean["components"], case.bom["components"]) if a != b]
            self.assertEqual(changed, [(case.label[1], case.label[1])], case.op)

    def test_phantom_names_avoid_what_the_image_provides(self):
        taken = set(BENCH["phantom_names"]) - {"strace"}
        cases = mutate.declared_cases("b", self.clean, ["M2"], small_bench(3), CFG, CATALOGUE, taken)
        self.assertEqual([c.label for c in cases], [("S2", "strace")])


class KeySizeRuleTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = make_rootfs(Path(self._tmp.name) / "root")
        add_bundle(self.root)
        self.ev = extract_rootfs(self.root, CFG)
        self.clean = truth.openwrt_bom(self.ev, CFG, CATALOGUE, "synthetic")

    def tearDown(self):
        self._tmp.cleanup()

    def key_size(self, doc):
        body = evaluate_rootfs(self.ev, [cyclonedx.parse(doc, "b.json", "")], CFG, now=cf.NOW)
        return [f for f in body["findings"] if f.message_key == "finding.C4.key_size"]

    def material(self, doc):
        return [c for c in doc["components"] if "relatedCryptoMaterialProperties" in c.get("cryptoProperties", {})]

    def test_changed_size_is_confirmed_at_its_offset(self):
        doc = truth.clone(self.clean)
        ec_key = next(c for c in self.material(doc) if c["cryptoProperties"]["relatedCryptoMaterialProperties"]["size"] == 256)
        ec_key["cryptoProperties"]["relatedCryptoMaterialProperties"]["size"] = 384
        found = self.key_size(doc)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].verdict, CONFIRMED)
        self.assertEqual((found[0].params["declared"], found[0].params["found"]), (384, 256))
        self.assertEqual(found[0].params["offset"], ec_key["evidence"]["occurrences"][0]["offset"])
        self.assertEqual(self.key_size(self.clean), [])

    def test_location_without_offset_binds_only_a_single_key(self):
        doc = truth.clone(self.clean)
        for comp in self.material(doc):
            comp["evidence"]["occurrences"][0].pop("offset")
            comp["cryptoProperties"]["relatedCryptoMaterialProperties"]["size"] = 4096
        self.assertEqual(self.key_size(doc), [], "two keys in one file: a location alone is ambiguous")
        (self.root / "etc/ssl/certs/ca-certificates.crt").write_bytes(cf.pem(cf.cert("one", cf.key("ec"))))
        self.ev = extract_rootfs(self.root, CFG)
        single = truth.openwrt_bom(self.ev, CFG, CATALOGUE, "synthetic")
        for comp in self.material(single):
            comp["evidence"]["occurrences"][0].pop("offset")
            comp["cryptoProperties"]["relatedCryptoMaterialProperties"]["size"] = 4096
        self.assertEqual([f.params["found"] for f in self.key_size(single)], [256])


class ScoreTests(unittest.TestCase):
    @staticmethod
    def finding(rule, verdict=CONFIRMED, **params):
        return Finding(rule, "t", verdict, f"finding.{rule}.x", EV, params=params)

    def test_subjects_follow_the_config(self):
        preds = score.predictions([
            self.finding("S4", component="a", provider="b"),
            self.finding("A2", model="vad", fields="license, hash"),
            self.finding("A2", NEEDS_REVIEW, model="stop", repo_license="Apache-2.0"),
            self.finding("C2", file="/x.pem", subject="CN=a"),
            self.finding("C1", verdict="NONE-FOUND", algorithm="md5"),
            self.finding("U0", reason="x"),
        ], BENCH)
        self.assertEqual(set(preds), {("S4", "a->b"), ("A2", "vad:license"), ("A2", "vad:hash"),
                                      ("A2", "stop:license"), ("C2", "CN=a")})

    def test_confirmed_wins_over_needs_review(self):
        preds = score.predictions([self.finding("S1", NEEDS_REVIEW, package="p"), self.finding("S1", package="p")], BENCH)
        self.assertEqual(preds, {("S1", "p"): CONFIRMED})

    def test_case_scoring_uses_the_control_and_side_effects(self):
        case = mutate.Case("b", "M1", 0, ("S1", "p"))
        control = {("C1", "md5"): CONFIRMED, ("S1", "q"): NEEDS_REVIEW}
        preds = {**control, ("S1", "p"): CONFIRMED, ("S4", "x->p"): CONFIRMED, ("S2", "z"): CONFIRMED}
        row = score.score_case(case, preds, control, BENCH)
        self.assertTrue(row["detected"])
        self.assertEqual(row["fp"], [["S2", "z"]])
        self.assertEqual(row["side_effects"], 1)
        missed = score.score_case(case, control, {**control, ("S1", "p"): CONFIRMED}, BENCH)
        self.assertFalse(missed["detected"], "a label already in the control is not attributed to the mutation")

    def test_aggregate_counts_precision_recall_and_control(self):
        rows = [{"base": "b", "op": "M1", "k": 0, "label": ["S1", "p"], "detected": True, "verdict": CONFIRMED, "fp": []},
                {"base": "b", "op": "M1", "k": 1, "label": ["S1", "q"], "detected": False, "verdict": None, "fp": []},
                {"base": "b", "op": "M2", "k": 0, "label": ["S2", "z"], "detected": True, "verdict": NEEDS_REVIEW,
                 "fp": [["S1", "y"]]}]
        controls = [score.control_row("b", {("C1", "md5"): CONFIRMED}),
                    score.control_row("c", {("S1", "y"): NEEDS_REVIEW})]
        out = score.aggregate(rows, controls, BENCH)
        self.assertEqual(out["per_class"]["S1"], {"tp": 1, "fp": 1, "fn": 1, "precision": 0.5, "recall": 0.5,
                                                  "f1": 0.5, "confirmed": 1})
        self.assertEqual(out["per_class"]["S2"]["recall"], 1.0)
        self.assertEqual(out["per_operator"]["M1"]["recall"], 0.5)
        self.assertEqual(out["macro"]["recall"], 0.75)
        self.assertEqual((out["control"]["fpr"], out["control"]["fpr_confirmed"]), (0.5, 0.0))


class ReleaseAndInjectTests(unittest.TestCase):
    def test_release_operators_on_a_synthetic_release(self):
        from triadbom.declared import esphome
        from tests.model_fixtures import write_release
        with tempfile.TemporaryDirectory() as tmp:
            models = {"okay_nabu": build_tflite(payload=b"\x01" * 64), "vad": build_tflite(payload=b"\x02" * 64)}
            paths = write_release(Path(tmp), models)
            release = esphome.load([p for p in paths if p.suffix != ".bin"])
        policy = config.load("policy")
        clean = truth.complete_release(release, policy, BENCH["metadata_fill"])
        for model in clean.models:
            for req in policy["ai_model_metadata"]["required"]:
                self.assertTrue(any(model.manifest.get(k) for k in req["manifest_keys"]), req["field"])
        embedded = {m.model_sha256 for m in clean.models}
        cases = mutate.release_cases("r", clean, embedded, policy, small_bench(1), ["M11", "M12", "M13", "M14"])
        self.assertEqual([c.label[0] for c in cases], ["A1", "A2", "X3", "A3"])
        self.assertEqual(len(release.models), 2, "operators work on copies")
        self.assertEqual(len(cases[0].release.models), 1)

    def test_inject_cases_label_what_the_scanner_reports(self):
        cases = mutate.inject_cases("b", ["E1", "E2", "E3", "E4"], small_bench(1), mutate.Keys(BENCH), cf.NOW, "/img.bin")
        self.assertEqual([c.label[0] for c in cases], ["C3", "C2", "C5", "A1"])
        self.assertEqual(cases[2].label, ("C5", "/img.bin"))
        self.assertIn(b"BEGIN CERTIFICATE", cases[0].inject[1])
        self.assertEqual(cases[3].inject[1][4:8], b"TFL3")


class BenchConfigTests(unittest.TestCase):
    def test_eighteen_operators_with_known_labels_and_subject_rules(self):
        ops = BENCH["operators"]
        self.assertEqual(len(ops), 18)
        self.assertEqual({op for op in ops}, {f"M{i}" for i in range(1, 15)} | {f"E{i}" for i in range(1, 5)})
        for op, spec in ops.items():
            self.assertIn(spec["label"], CFG["rules"], op)
            self.assertIn(spec["label"], BENCH["subjects"], op)
            for rule in spec["side_effects"]:
                self.assertIn(rule, CFG["rules"], op)

    def test_base_selection_is_one_per_subtarget_plus_the_extras(self):
        lock = json.loads((runner.REPO / "corpus" / "openwrt.lock.json").read_text(encoding="utf-8"))
        bases = runner.openwrt_bases(BENCH, lock)
        subs = {t["subtarget"] for t in lock["targets"] if t["release"] == BENCH["bases"]["openwrt_release"]}
        self.assertEqual(len(bases), len(subs) + len(BENCH["bases"]["openwrt_extra"]))
        self.assertEqual(len({runner.base_id(t) for t in bases}), len(bases))


if __name__ == "__main__":
    unittest.main()
